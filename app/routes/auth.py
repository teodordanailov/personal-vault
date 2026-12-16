"""Authentication, session lifecycle, rate limiting, and passphrase recovery routes."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from app.config import Settings
from app.deps import (
    clear_session_cookie,
    create_session_record,
    delete_session_by_cookie,
    format_utc_iso,
    get_client_ip,
    get_db,
    get_settings,
    set_session_cookie,
    utc_now,
)
from app.schemas import LoginRequest, RecoverCompleteRequest, RecoverVerifyRequest
from app.security import (
    check_rate_limit,
    clear_auth_failures,
    decrypt_server_text,
    hash_secret,
    record_auth_failure,
    sign_ephemeral_token,
    verify_ephemeral_token,
    verify_secret,
)
from app.totp import consume_backup_code, verify_totp_code

router = APIRouter(prefix="/api/auth", tags=["auth"])

_RECOVERY_TOKEN_PURPOSE = "recover-passphrase"
_RECOVERY_TOKEN_TTL_SECONDS = 600


def require_initialized_vault(db: sqlite3.Connection) -> sqlite3.Row:
    row = db.execute(
        """
        SELECT
            setup_completed,
            kdf_params_json,
            auth_hash,
            recovery_auth_hash,
            wrapped_vault_key_passphrase,
            wrapped_vault_key_recovery,
            totp_secret_enc,
            totp_last_used_step,
            totp_reset_required,
            totp_backup_codes_json
        FROM vault_config
        WHERE id = 1
        """
    ).fetchone()
    if row is None or row["setup_completed"] != 1:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vault setup has not been completed",
        )
    return row


def enforce_rate_limit(db: sqlite3.Connection, rate_key: str) -> None:
    allowed, retry_after = check_rate_limit(db, rate_key)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed authentication attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )


def _auth_hash_digest(auth_hash: str) -> str:
    return hashlib.sha256(auth_hash.encode("utf-8")).hexdigest()


def verify_and_consume_second_factor(
    db: sqlite3.Connection,
    settings: Settings,
    totp_secret_enc: str,
    totp_code: str | None,
    backup_code: str | None,
    *,
    issue_session: bool = False,
) -> str | None:
    """Atomically verify a TOTP code (with replay guard) or consume a single-use backup code."""
    normalized_totp = (totp_code or "").strip()
    normalized_backup = (backup_code or "").strip()
    if not normalized_totp and not normalized_backup:
        raise ValueError("Missing second factor")

    now_iso = format_utc_iso(utc_now())
    raw_session: str | None = None

    try:
        db.execute("BEGIN IMMEDIATE")
        fresh = db.execute(
            """
            SELECT totp_last_used_step, totp_backup_codes_json
            FROM vault_config
            WHERE id = 1
            """
        ).fetchone()

        if normalized_totp:
            secret = decrypt_server_text(settings.server_secret, totp_secret_enc)
            ok, matched_step = verify_totp_code(
                secret,
                normalized_totp,
                fresh["totp_last_used_step"],
            )
            if not ok or matched_step is None:
                raise ValueError("Invalid TOTP code")
            db.execute(
                "UPDATE vault_config SET totp_last_used_step = ?, updated_at = ? WHERE id = 1",
                (matched_step, now_iso),
            )
        else:
            hashed_codes = json.loads(fresh["totp_backup_codes_json"] or "[]")
            matched, remaining = consume_backup_code(hashed_codes, normalized_backup)
            if not matched:
                raise ValueError("Invalid backup code")
            db.execute(
                "UPDATE vault_config SET totp_backup_codes_json = ?, updated_at = ? WHERE id = 1",
                (json.dumps(remaining), now_iso),
            )

        if issue_session:
            raw_session, _ = create_session_record(db, settings.session_ttl_hours)

        db.commit()
    except Exception:
        db.rollback()
        raise

    return raw_session


@router.get("/params")
def get_auth_params(db: sqlite3.Connection = Depends(get_db)) -> dict:
    """Return the client PBKDF2 key-derivation parameters for login."""
    row = require_initialized_vault(db)
    return {"kdfParams": json.loads(row["kdf_params_json"])}


@router.post("/login")
def login(
    payload: LoginRequest,
    response: Response,
    settings: Settings = Depends(get_settings),
    db: sqlite3.Connection = Depends(get_db),
    client_ip: str = Depends(get_client_ip),
) -> dict:
    """Authenticate with authKey and TOTP/backup code (or bypass 2FA during host reset)."""
    row = require_initialized_vault(db)
    enforce_rate_limit(db, client_ip)

    if not verify_secret(row["auth_hash"], payload.authKey):
        record_auth_failure(db, client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    totp_reset_required = row["totp_reset_required"] == 1
    raw_session: str | None
    if totp_reset_required:
        with db:
            raw_session, _ = create_session_record(db, settings.session_ttl_hours)
    else:
        try:
            raw_session = verify_and_consume_second_factor(
                db,
                settings,
                row["totp_secret_enc"],
                payload.totpCode,
                payload.backupCode,
                issue_session=True,
            )
        except ValueError as exc:
            record_auth_failure(db, client_ip)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
            ) from exc

    if raw_session is None:
        raise RuntimeError("Session creation failed")
    clear_auth_failures(db, client_ip)
    set_session_cookie(response, raw_session, settings)
    return {
        "kdfParams": json.loads(row["kdf_params_json"]),
        "wrappedVaultKeyPassphrase": json.loads(row["wrapped_vault_key_passphrase"]),
        "totpResetRequired": totp_reset_required,
    }


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
    db: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Invalidate the current session row and clear the vault_session cookie."""
    delete_session_by_cookie(request, db)
    clear_session_cookie(response, settings)
    return {"ok": True}


@router.post("/recover/verify")
def recover_verify(
    payload: RecoverVerifyRequest,
    settings: Settings = Depends(get_settings),
    db: sqlite3.Connection = Depends(get_db),
    client_ip: str = Depends(get_client_ip),
) -> dict:
    """Verify Recovery Key + second factor and issue a short-lived recovery token."""
    row = require_initialized_vault(db)
    enforce_rate_limit(db, client_ip)

    if not verify_secret(row["recovery_auth_hash"], payload.recoveryAuthKey):
        record_auth_failure(db, client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid recovery credentials",
        )

    try:
        verify_and_consume_second_factor(
            db,
            settings,
            row["totp_secret_enc"],
            payload.totpCode,
            payload.backupCode,
            issue_session=False,
        )
    except ValueError as exc:
        record_auth_failure(db, client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid recovery credentials",
        ) from exc

    clear_auth_failures(db, client_ip)
    recovery_token = sign_ephemeral_token(
        settings.server_secret,
        purpose=_RECOVERY_TOKEN_PURPOSE,
        payload={"auth_digest": _auth_hash_digest(row["auth_hash"])},
        ttl_seconds=_RECOVERY_TOKEN_TTL_SECONDS,
    )
    return {
        "recoveryToken": recovery_token,
        "wrappedVaultKeyRecovery": json.loads(row["wrapped_vault_key_recovery"]),
    }


@router.post("/recover/complete")
def recover_complete(
    payload: RecoverCompleteRequest,
    response: Response,
    settings: Settings = Depends(get_settings),
    db: sqlite3.Connection = Depends(get_db),
    client_ip: str = Depends(get_client_ip),
) -> dict:
    """Rotate Master Passphrase credentials, invalidate all old sessions, and log in."""
    require_initialized_vault(db)
    enforce_rate_limit(db, client_ip)

    try:
        token_data = verify_ephemeral_token(
            settings.server_secret,
            _RECOVERY_TOKEN_PURPOSE,
            payload.recoveryToken,
        )
    except ValueError as exc:
        record_auth_failure(db, client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired recovery token",
        ) from exc

    token_digest = token_data.get("auth_digest")
    if not isinstance(token_digest, str) or not token_digest:
        record_auth_failure(db, client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid recovery token payload",
        )

    new_auth_hash = hash_secret(payload.newAuthKey)
    kdf_params_json = payload.kdfParams.model_dump_json()
    wrapped_pass_json = payload.newWrappedVaultKeyPassphrase.model_dump_json()
    now_iso = format_utc_iso(utc_now())

    try:
        db.execute("BEGIN IMMEDIATE")
        fresh = db.execute(
            "SELECT auth_hash, totp_reset_required FROM vault_config WHERE id = 1"
        ).fetchone()
        current_digest = _auth_hash_digest(fresh["auth_hash"])
        if not hmac.compare_digest(token_digest, current_digest):
            raise ValueError("Recovery token already used")

        db.execute(
            """
            UPDATE vault_config
            SET kdf_params_json = ?,
                auth_hash = ?,
                wrapped_vault_key_passphrase = ?,
                updated_at = ?
            WHERE id = 1
            """,
            (kdf_params_json, new_auth_hash, wrapped_pass_json, now_iso),
        )
        db.execute("DELETE FROM sessions")
        raw_session, _ = create_session_record(db, settings.session_ttl_hours)
        db.commit()
    except ValueError as exc:
        db.rollback()
        record_auth_failure(db, client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or already used recovery token",
        ) from exc
    except Exception:
        db.rollback()
        raise

    clear_auth_failures(db, client_ip)
    set_session_cookie(response, raw_session, settings)
    return {"ok": True, "totpResetRequired": fresh["totp_reset_required"] == 1}
