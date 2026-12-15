"""Authenticated encrypted vault CRUD, passphrase/2FA rotation, and backup import routes."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from uuid import UUID

import pyotp
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import JSONResponse

from app.config import Settings
from app.deps import format_utc_iso, get_client_ip, get_db, get_settings, require_session, utc_now
from app.routes.auth import (
    enforce_rate_limit,
    require_initialized_vault,
    verify_and_consume_second_factor,
)
from app.schemas import (
    BackupCodesRegenerateRequest,
    BackupImportRequest,
    PassphraseChangeRequest,
    TotpRotateConfirmRequest,
    TotpRotateStartRequest,
    VaultItemPutRequest,
)
from app.security import (
    clear_auth_failures,
    encrypt_server_text,
    hash_secret,
    record_auth_failure,
    sign_ephemeral_token,
    verify_ephemeral_token,
    verify_secret,
)
from app.totp import (
    build_totp_qr_svg_data_uri,
    generate_backup_codes,
    generate_totp_secret,
    verify_totp_code,
)

router = APIRouter(prefix="/api/vault", tags=["vault"])

_ROTATE_TOKEN_PURPOSE = "rotate-totp"
_ROTATE_TOKEN_TTL_SECONDS = 900
_TOTP_ISSUER = "Personal vault"
_TOTP_ACCOUNT = "Owner"


def _require_vault_context(
    session: dict = Depends(require_session),
    db: sqlite3.Connection = Depends(get_db),
) -> tuple[dict, sqlite3.Row]:
    """Require an authenticated session on an initialized vault (allows forced 2FA reset)."""
    row = require_initialized_vault(db)
    return session, row


def _require_active_vault(
    ctx: tuple[dict, sqlite3.Row] = Depends(_require_vault_context),
) -> tuple[dict, sqlite3.Row]:
    """Require an authenticated session with active 2FA (blocks vault until 2FA re-enrolled)."""
    session, row = ctx
    if row["totp_reset_required"] == 1:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="TOTP 2FA re-enrollment required",
        )
    return session, row


def _verify_auth_key(
    db: sqlite3.Connection,
    client_ip: str,
    row: sqlite3.Row,
    auth_key: str,
) -> None:
    if not verify_secret(row["auth_hash"], auth_key):
        record_auth_failure(db, client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )


def _verify_second_factor_or_401(
    db: sqlite3.Connection,
    settings: Settings,
    client_ip: str,
    row: sqlite3.Row,
    totp_code: str | None,
    backup_code: str | None,
) -> None:
    try:
        verify_and_consume_second_factor(
            db,
            settings,
            row["totp_secret_enc"],
            totp_code,
            backup_code,
            issue_session=False,
        )
    except ValueError as exc:
        record_auth_failure(db, client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        ) from exc


def _totp_enc_digest(totp_secret_enc: str | None) -> str:
    return hashlib.sha256((totp_secret_enc or "").encode("utf-8")).hexdigest()


def _conflict_response(current_revision: int) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={"detail": "Revision conflict", "currentRevision": current_revision},
    )


@router.get("/bundle")
def get_vault_bundle(
    ctx: tuple[dict, sqlite3.Row] = Depends(_require_active_vault),
    db: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Return KDF parameters, wrapped VaultKey, and all opaque encrypted items."""
    _, row = ctx
    rows = db.execute(
        """
        SELECT id, kind, revision, payload, created_at, updated_at
        FROM encrypted_items
        ORDER BY created_at ASC, id ASC
        """
    ).fetchall()
    return {
        "kdfParams": json.loads(row["kdf_params_json"]),
        "wrappedVaultKeyPassphrase": json.loads(row["wrapped_vault_key_passphrase"]),
        "items": [
            {
                "id": item["id"],
                "kind": item["kind"],
                "revision": item["revision"],
                "payload": json.loads(item["payload"]),
                "createdAt": item["created_at"],
                "updatedAt": item["updated_at"],
            }
            for item in rows
        ],
    }


@router.put("/items/{id}")
def put_vault_item(
    id: UUID,
    payload: VaultItemPutRequest,
    ctx: tuple[dict, sqlite3.Row] = Depends(_require_active_vault),
    db: sqlite3.Connection = Depends(get_db),
):
    """Create or update an encrypted item with optimistic concurrency control."""
    item_id = str(id)
    now_iso = format_utc_iso(utc_now())
    payload_json = payload.payload.model_dump_json()

    try:
        db.execute("BEGIN IMMEDIATE")
        existing = db.execute(
            "SELECT id, kind, revision, created_at FROM encrypted_items WHERE id = ?",
            (item_id,),
        ).fetchone()

        if existing is None:
            if payload.expectedRevision != 0:
                db.rollback()
                return _conflict_response(0)
            new_revision = 1
            created_at = now_iso
            db.execute(
                """
                INSERT INTO encrypted_items (id, kind, revision, payload, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (item_id, payload.kind, new_revision, payload_json, created_at, now_iso),
            )
        else:
            current_revision = existing["revision"]
            if payload.expectedRevision != current_revision:
                db.rollback()
                return _conflict_response(current_revision)
            new_revision = current_revision + 1
            created_at = existing["created_at"]
            db.execute(
                """
                UPDATE encrypted_items
                SET kind = ?, revision = ?, payload = ?, updated_at = ?
                WHERE id = ?
                """,
                (payload.kind, new_revision, payload_json, now_iso, item_id),
            )

        db.commit()
    except Exception:
        db.rollback()
        raise

    return {
        "id": item_id,
        "kind": payload.kind,
        "revision": new_revision,
        "createdAt": created_at,
        "updatedAt": now_iso,
    }


@router.delete("/items/{id}")
def delete_vault_item(
    id: UUID,
    ctx: tuple[dict, sqlite3.Row] = Depends(_require_active_vault),
    db: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Permanently delete an encrypted item by UUID."""
    with db:
        db.execute("DELETE FROM encrypted_items WHERE id = ?", (str(id),))
    return {"ok": True}


@router.post("/passphrase")
def change_passphrase(
    payload: PassphraseChangeRequest,
    ctx: tuple[dict, sqlite3.Row] = Depends(_require_active_vault),
    db: sqlite3.Connection = Depends(get_db),
    client_ip: str = Depends(get_client_ip),
) -> dict:
    """Verify current authKey, rotate Master Passphrase credentials, and invalidate other sessions."""
    session, row = ctx
    enforce_rate_limit(db, client_ip)
    _verify_auth_key(db, client_ip, row, payload.currentAuthKey)

    new_auth_hash = hash_secret(payload.newAuthKey)
    kdf_params_json = payload.kdfParams.model_dump_json()
    wrapped_pass_json = payload.newWrappedVaultKeyPassphrase.model_dump_json()
    now_iso = format_utc_iso(utc_now())

    try:
        db.execute("BEGIN IMMEDIATE")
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
        db.execute("DELETE FROM sessions WHERE id != ?", (session["id"],))
        db.commit()
    except Exception:
        db.rollback()
        raise

    clear_auth_failures(db, client_ip)
    return {"ok": True}


@router.post("/2fa/rotate/start")
def start_2fa_rotation(
    payload: TotpRotateStartRequest,
    ctx: tuple[dict, sqlite3.Row] = Depends(_require_vault_context),
    settings: Settings = Depends(get_settings),
    db: sqlite3.Connection = Depends(get_db),
    client_ip: str = Depends(get_client_ip),
) -> dict:
    """Begin TOTP rotation (or forced re-enrollment when totp_reset_required == 1)."""
    session, row = ctx
    enforce_rate_limit(db, client_ip)
    _verify_auth_key(db, client_ip, row, payload.authKey)

    if row["totp_reset_required"] != 1:
        _verify_second_factor_or_401(
            db,
            settings,
            client_ip,
            row,
            payload.totpCode,
            payload.backupCode,
        )

    clear_auth_failures(db, client_ip)
    secret = generate_totp_secret()
    otpauth_uri = pyotp.TOTP(secret).provisioning_uri(
        name=_TOTP_ACCOUNT,
        issuer_name=_TOTP_ISSUER,
    )
    qr_svg_data_uri = build_totp_qr_svg_data_uri(
        secret,
        issuer=_TOTP_ISSUER,
        account=_TOTP_ACCOUNT,
    )
    rotate_token = sign_ephemeral_token(
        settings.server_secret,
        purpose=_ROTATE_TOKEN_PURPOSE,
        payload={
            "secret": secret,
            "session_id": session["id"],
            "prev_totp_digest": _totp_enc_digest(row["totp_secret_enc"]),
        },
        ttl_seconds=_ROTATE_TOKEN_TTL_SECONDS,
    )
    return {
        "rotateToken": rotate_token,
        "secret": secret,
        "otpauthUri": otpauth_uri,
        "qrSvgDataUri": qr_svg_data_uri,
    }


@router.post("/2fa/rotate/confirm")
def confirm_2fa_rotation(
    payload: TotpRotateConfirmRequest,
    ctx: tuple[dict, sqlite3.Row] = Depends(_require_vault_context),
    settings: Settings = Depends(get_settings),
    db: sqlite3.Connection = Depends(get_db),
    client_ip: str = Depends(get_client_ip),
) -> dict:
    """Confirm new TOTP secret, clear totp_reset_required, and issue 8 fresh backup codes."""
    session, _ = ctx
    enforce_rate_limit(db, client_ip)
    try:
        token_data = verify_ephemeral_token(
            settings.server_secret,
            _ROTATE_TOKEN_PURPOSE,
            payload.rotateToken,
        )
    except ValueError as exc:
        record_auth_failure(db, client_ip)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired rotation token",
        ) from exc

    secret = token_data.get("secret")
    token_session_id = token_data.get("session_id")
    prev_totp_digest = token_data.get("prev_totp_digest")
    if (
        not isinstance(secret, str)
        or not secret
        or not isinstance(token_session_id, str)
        or not hmac.compare_digest(token_session_id, session["id"])
        or not isinstance(prev_totp_digest, str)
    ):
        record_auth_failure(db, client_ip)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid rotation token payload",
        )

    totp_ok, matched_step = verify_totp_code(secret, payload.totpCode, last_used_step=None)
    if not totp_ok or matched_step is None:
        record_auth_failure(db, client_ip)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid TOTP verification code",
        )

    totp_secret_enc = encrypt_server_text(settings.server_secret, secret)
    backup_codes_plain, backup_codes_hashed = generate_backup_codes(8)
    backup_codes_json = json.dumps(backup_codes_hashed)
    now_iso = format_utc_iso(utc_now())

    try:
        db.execute("BEGIN IMMEDIATE")
        fresh = db.execute("SELECT totp_secret_enc FROM vault_config WHERE id = 1").fetchone()
        if fresh is None or not hmac.compare_digest(
            _totp_enc_digest(fresh["totp_secret_enc"]),
            prev_totp_digest,
        ):
            db.rollback()
            record_auth_failure(db, client_ip)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Rotation token already used or superseded",
            )

        db.execute(
            """
            UPDATE vault_config
            SET totp_secret_enc = ?,
                totp_last_used_step = ?,
                totp_reset_required = 0,
                totp_backup_codes_json = ?,
                updated_at = ?
            WHERE id = 1
            """,
            (totp_secret_enc, matched_step, backup_codes_json, now_iso),
        )
        db.commit()
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise

    clear_auth_failures(db, client_ip)
    return {"ok": True, "backupCodes": backup_codes_plain}


@router.post("/2fa/backup-codes")
def regenerate_backup_codes(
    payload: BackupCodesRegenerateRequest,
    ctx: tuple[dict, sqlite3.Row] = Depends(_require_active_vault),
    settings: Settings = Depends(get_settings),
    db: sqlite3.Connection = Depends(get_db),
    client_ip: str = Depends(get_client_ip),
) -> dict:
    """Verify current authKey + 2FA and replace all backup codes with 8 fresh ones."""
    _, row = ctx
    enforce_rate_limit(db, client_ip)
    _verify_auth_key(db, client_ip, row, payload.authKey)
    _verify_second_factor_or_401(
        db,
        settings,
        client_ip,
        row,
        payload.totpCode,
        payload.backupCode,
    )

    backup_codes_plain, backup_codes_hashed = generate_backup_codes(8)
    backup_codes_json = json.dumps(backup_codes_hashed)
    now_iso = format_utc_iso(utc_now())

    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            "UPDATE vault_config SET totp_backup_codes_json = ?, updated_at = ? WHERE id = 1",
            (backup_codes_json, now_iso),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise

    clear_auth_failures(db, client_ip)
    return {"ok": True, "backupCodes": backup_codes_plain}


@router.post("/backup/import")
def import_vault_backup(
    payload: BackupImportRequest,
    ctx: tuple[dict, sqlite3.Row] = Depends(_require_active_vault),
    db: sqlite3.Connection = Depends(get_db),
    client_ip: str = Depends(get_client_ip),
) -> dict:
    """Atomically replace all encrypted_items from a validated backup payload."""
    _, row = ctx
    enforce_rate_limit(db, client_ip)
    _verify_auth_key(db, client_ip, row, payload.authKey)
    now_iso = format_utc_iso(utc_now())

    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM encrypted_items")
        if payload.items:
            db.executemany(
                """
                INSERT INTO encrypted_items (id, kind, revision, payload, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        str(item.id),
                        item.kind,
                        item.revision,
                        item.payload.model_dump_json(),
                        now_iso,
                        now_iso,
                    )
                    for item in payload.items
                ],
            )
        db.commit()
    except Exception:
        db.rollback()
        raise

    clear_auth_failures(db, client_ip)
    return {"ok": True, "importedCount": len(payload.items)}
