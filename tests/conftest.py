"""Shared pytest fixtures for vault API tests."""

from __future__ import annotations

import time

import pyotp
import pytest
from fastapi.testclient import TestClient

from app.config import load_settings
from app.main import create_app


@pytest.fixture
def client(tmp_path):
    """Create an isolated FastAPI TestClient backed by a temporary DATA_DIR."""
    settings = load_settings({"DATA_DIR": str(tmp_path), "COOKIE_SECURE": "false"})
    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def setup_client(tmp_path):
    """Create a TestClient with an already-initialized vault and active session."""
    settings = load_settings({"DATA_DIR": str(tmp_path), "COOKIE_SECURE": "false"})
    app = create_app(settings)

    with TestClient(app) as test_client:
        preview = test_client.post("/api/setup/totp-preview").json()

        # Avoid straddling a 30s TOTP boundary while submitting the previous step code,
        # so the current step remains unused for the caller's first TOTP login test.
        now = time.time()
        if now % 30 > 28.5:
            time.sleep(30.1 - (now % 30))
            now = time.time()
        setup_code = pyotp.TOTP(preview["secret"]).at(int(now) - 30)

        auth_key = "client-derived-auth-key-base64"
        recovery_auth_key = "client-derived-recovery-auth-key-base64"
        wrapped_pass = {"v": 1, "iv": "aXYxMjM0NTY3ODkw", "ct": "Y3Qx"}
        wrapped_rec = {"v": 1, "iv": "aXYxMjM0NTY3ODkx", "ct": "Y3Qy"}

        setup_resp = test_client.post(
            "/api/setup",
            json={
                "kdfParams": {
                    "algorithm": "PBKDF2-SHA256",
                    "iterations": 600000,
                    "salt": "c2FsdDEyMzQ1Njc4OTA=",
                },
                "authKey": auth_key,
                "recoveryAuthKey": recovery_auth_key,
                "wrappedVaultKeyPassphrase": wrapped_pass,
                "wrappedVaultKeyRecovery": wrapped_rec,
                "setupToken": preview["setupToken"],
                "totpCode": setup_code,
            },
        )
        assert setup_resp.status_code == 200

        ctx = {
            "settings": settings,
            "totp_secret": preview["secret"],
            "auth_key": auth_key,
            "recovery_auth_key": recovery_auth_key,
            "wrapped_pass": wrapped_pass,
            "wrapped_rec": wrapped_rec,
            "backup_codes": setup_resp.json()["backupCodes"],
        }
        yield test_client, ctx
