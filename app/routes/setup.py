"""Vault status, one-time initial setup, and clean-instance .vault.json restore routes."""

from __future__ import annotations

import json
import sqlite3

import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from app.config import Settings
from app.deps import (
    create_session_record,
    format_utc_iso,
    get_active_session,
    get_db,
    get_settings,
    set_session_cookie,
    utc_now,
)
from app.schemas import EncryptedItemIn, SetupRequest, SetupRestoreRequest
from app.security import (
    encrypt_server_text,
    hash_secret,
    sign_ephemeral_token,
    verify_ephemeral_token,
)
from app.totp import (
    build_totp_qr_svg_data_uri,
    generate_backup_codes,
    generate_totp_secret,
    verify_totp_code,
)

router = APIRouter(prefix="/api", tags=["setup"])

_SETUP_TOKEN_PURPOSE = "setup-totp"
_SETUP_TOKEN_TTL_SECONDS = 900
_TOTP_ISSUER = "Personal vault"
_TOTP_ACCOUNT = "Owner"


def _ensure_setup_incomplete(db: sqlite3.Connection) -> None:
    row = db.execute("SELECT setup_completed FROM vault_config WHERE id = 1").fetchone()
    if row is not None and row["setup_completed"] == 1:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Vault setup is already completed",
        )


def _complete_initial_setup(
    payload: SetupRequest,
    items: list[EncryptedItemIn],
    response: Response,
    settings: Settings,
    db: sqlite3.Connection,
) -> dict:
    _ensure_setup_incomplete(db)

    try:
        token_data = verify_ephemeral_token(
            settings.server_secret,
            _SETUP_TOKEN_PURPOSE,
            payload.setupToken,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired setup token",
        ) from exc

    secret = token_data.get("secret")
    if not isinstance(secret, str) or not secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid setup token payload",
        )

    totp_ok, matched_step = verify_totp_code(secret, payload.totpCode, last_used_step=None)
    if not totp_ok or matched_step is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid TOTP verification code",
        )

    totp_secret_enc = encrypt_server_text(settings.server_secret, secret)
    auth_hash = hash_secret(payload.authKey)
    recovery_auth_hash = hash_secret(payload.recoveryAuthKey)
    backup_codes_plain, backup_codes_hashed = generate_backup_codes(8)

    kdf_params_json = payload.kdfParams.model_dump_json()
    wrapped_pass_json = payload.wrappedVaultKeyPassphrase.model_dump_json()
    wrapped_rec_json = payload.wrappedVaultKeyRecovery.model_dump_json()
    backup_codes_json = json.dumps(backup_codes_hashed)
    now_iso = format_utc_iso(utc_now())

    try:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT setup_completed FROM vault_config WHERE id = 1").fetchone()
        if row is not None and row["setup_completed"] == 1:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Vault setup is already completed",
            )

        db.execute(
            """
            INSERT INTO vault_config (
                id,
                setup_completed,
                kdf_params_json,
                auth_hash,
                recovery_auth_hash,
                wrapped_vault_key_passphrase,
                wrapped_vault_key_recovery,
                totp_secret_enc,
                totp_last_used_step,
                totp_reset_required,
                totp_backup_codes_json,
                created_at,
                updated_at
            ) VALUES (1, 1, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                setup_completed = 1,
                kdf_params_json = excluded.kdf_params_json,
                auth_hash = excluded.auth_hash,
                recovery_auth_hash = excluded.recovery_auth_hash,
                wrapped_vault_key_passphrase = excluded.wrapped_vault_key_passphrase,
                wrapped_vault_key_recovery = excluded.wrapped_vault_key_recovery,
                totp_secret_enc = excluded.totp_secret_enc,
                totp_last_used_step = excluded.totp_last_used_step,
                totp_reset_required = 0,
                totp_backup_codes_json = excluded.totp_backup_codes_json,
                updated_at = excluded.updated_at
            """,
            (
                kdf_params_json,
                auth_hash,
                recovery_auth_hash,
                wrapped_pass_json,
                wrapped_rec_json,
                totp_secret_enc,
                matched_step,
                backup_codes_json,
                now_iso,
                now_iso,
            ),
        )

        if items:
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
                    for item in items
                ],
            )

        raw_session, _ = create_session_record(db, settings.session_ttl_hours)
        db.commit()
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise

    set_session_cookie(response, raw_session, settings)
    return {"ok": True, "backupCodes": backup_codes_plain}


@router.get("/status")
def get_status(
    request: Request,
    db: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Return vault initialization, session authentication, and forced-2FA status."""
    app_version = getattr(request.app.state, "app_version", "v0.0.0-dev")
    row = db.execute(
        "SELECT setup_completed, totp_reset_required FROM vault_config WHERE id = 1"
    ).fetchone()
    setup_completed = bool(row is not None and row["setup_completed"] == 1)
    if not setup_completed:
        return {
            "setupCompleted": False,
            "authenticated": False,
            "totpResetRequired": False,
            "version": app_version,
        }

    session = get_active_session(request, db)
    authenticated = session is not None
    totp_reset_required = bool(authenticated and row["totp_reset_required"] == 1)
    return {
        "setupCompleted": True,
        "authenticated": authenticated,
        "totpResetRequired": totp_reset_required,
        "version": app_version,
    }


@router.post("/setup/totp-preview")
def create_setup_totp_preview(
    settings: Settings = Depends(get_settings),
    db: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Generate a temporary signed TOTP secret and local SVG QR code prior to setup."""
    _ensure_setup_incomplete(db)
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
    setup_token = sign_ephemeral_token(
        settings.server_secret,
        purpose=_SETUP_TOKEN_PURPOSE,
        payload={"secret": secret},
        ttl_seconds=_SETUP_TOKEN_TTL_SECONDS,
    )
    return {
        "setupToken": setup_token,
        "secret": secret,
        "otpauthUri": otpauth_uri,
        "qrSvgDataUri": qr_svg_data_uri,
    }


@router.post("/setup")
def complete_setup(
    payload: SetupRequest,
    response: Response,
    settings: Settings = Depends(get_settings),
    db: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Perform one-time vault initialization with Master Passphrase, Recovery Key, and 2FA."""
    return _complete_initial_setup(payload, [], response, settings, db)


@router.post("/setup/restore")
def complete_setup_restore(
    payload: SetupRestoreRequest,
    response: Response,
    settings: Settings = Depends(get_settings),
    db: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Initialize a clean vault instance from a .vault.json backup atomically."""
    return _complete_initial_setup(payload, payload.items, response, settings, db)
