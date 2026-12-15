import sqlite3
from datetime import timedelta

import pyotp
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient

from app.config import load_settings
from app.db import get_connection
from app.deps import format_utc_iso, get_client_ip, require_session, utc_now
from app.main import create_app
from app.security import sign_ephemeral_token


def test_health_and_security_headers(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert isinstance(body["version"], str) and body["version"]
    expected_csp = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
    csp = r.headers["content-security-policy"]
    assert csp == expected_csp
    assert "unsafe-inline" not in csp
    assert "wasm-unsafe-eval" not in csp
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "no-referrer"


def test_setup_flow_completes_once_and_locks_permanently(client):
    status_before = client.get("/api/status").json()
    assert status_before["setupCompleted"] is False
    assert status_before["authenticated"] is False
    assert status_before["totpResetRequired"] is False
    assert isinstance(status_before["version"], str) and status_before["version"]
    preview_resp = client.post("/api/setup/totp-preview")
    assert preview_resp.status_code == 200
    preview = preview_resp.json()
    assert preview["qrSvgDataUri"].startswith("data:image/svg+xml;base64,")
    assert "otpauth://totp/" in preview["otpauthUri"]
    assert preview["secret"]
    assert preview["setupToken"]

    code = pyotp.TOTP(preview["secret"]).now()
    payload = {
        "kdfParams": {
            "algorithm": "PBKDF2-SHA256",
            "iterations": 600000,
            "salt": "c2FsdDEyMzQ1Njc4OTA=",
        },
        "authKey": "client-derived-auth-key-base64",
        "recoveryAuthKey": "client-derived-recovery-auth-key-base64",
        "wrappedVaultKeyPassphrase": {"v": 1, "iv": "aXYxMjM0NTY3ODkw", "ct": "Y3Qx"},
        "wrappedVaultKeyRecovery": {"v": 1, "iv": "aXYxMjM0NTY3ODkx", "ct": "Y3Qy"},
        "setupToken": preview["setupToken"],
        "totpCode": code,
    }
    r = client.post("/api/setup", json=payload)
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert len(body["backupCodes"]) == 8
    assert "vault_session" in r.cookies
    set_cookie = r.headers["set-cookie"].lower()
    assert "httponly" in set_cookie
    assert "samesite=strict" in set_cookie

    status_after = client.get("/api/status").json()
    assert status_after["setupCompleted"] is True
    assert status_after["authenticated"] is True
    assert status_after["totpResetRequired"] is False
    assert isinstance(status_after["version"], str) and status_after["version"]
    assert client.post("/api/setup", json=payload).status_code == 403
    assert client.post("/api/setup/totp-preview").status_code == 403
    assert client.post("/api/setup/restore", json={**payload, "items": []}).status_code == 403


def test_clean_instance_setup_restore_imports_items_atomically(client):
    preview = client.post("/api/setup/totp-preview").json()
    code = pyotp.TOTP(preview["secret"]).now()
    r = client.post(
        "/api/setup/restore",
        json={
            "kdfParams": {
                "algorithm": "PBKDF2-SHA256",
                "iterations": 600000,
                "salt": "c2FsdDEyMzQ1Njc4OTA=",
            },
            "authKey": "restored-auth-key",
            "recoveryAuthKey": "restored-recovery-auth-key",
            "wrappedVaultKeyPassphrase": {"v": 1, "iv": "aXYx", "ct": "Y3Qx"},
            "wrappedVaultKeyRecovery": {"v": 1, "iv": "aXYy", "ct": "Y3Qy"},
            "setupToken": preview["setupToken"],
            "totpCode": code,
            "items": [
                {
                    "id": "11111111-1111-4111-8111-111111111111",
                    "kind": "note",
                    "revision": 1,
                    "payload": {"v": 1, "iv": "aXY=", "ct": "Y3Q="},
                }
            ],
        },
    )
    assert r.status_code == 200
    assert r.json()["ok"] is True
    assert len(r.json()["backupCodes"]) == 8
    assert "vault_session" in r.cookies

    conn: sqlite3.Connection = get_connection(client.app.state.settings.db_path)
    try:
        rows = conn.execute("SELECT id, kind, revision FROM encrypted_items").fetchall()
        assert len(rows) == 1
        assert rows[0]["id"] == "11111111-1111-4111-8111-111111111111"
        assert rows[0]["kind"] == "note"
        assert rows[0]["revision"] == 1
    finally:
        conn.close()

    assert client.post("/api/setup/restore", json={"setupToken": "x"}).status_code in (403, 422)


def test_setup_rejects_bad_token_or_totp_without_mutating_state(client):
    preview = client.post("/api/setup/totp-preview").json()
    base_payload = {
        "kdfParams": {
            "algorithm": "PBKDF2-SHA256",
            "iterations": 600000,
            "salt": "c2FsdDEyMzQ1Njc4OTA=",
        },
        "authKey": "client-derived-auth-key-base64",
        "recoveryAuthKey": "client-derived-recovery-auth-key-base64",
        "wrappedVaultKeyPassphrase": {"v": 1, "iv": "aXYxMjM0NTY3ODkw", "ct": "Y3Qx"},
        "wrappedVaultKeyRecovery": {"v": 1, "iv": "aXYxMjM0NTY3ODkx", "ct": "Y3Qy"},
        "setupToken": preview["setupToken"],
        "totpCode": "000000",
    }

    bad_totp = client.post("/api/setup", json=base_payload)
    assert bad_totp.status_code == 400

    bad_token = client.post(
        "/api/setup",
        json={**base_payload, "setupToken": "tampered.token", "totpCode": "123456"},
    )
    assert bad_token.status_code == 400

    assert client.get("/api/status").json()["setupCompleted"] is False


def test_setup_restore_rejects_duplicate_item_ids_and_expired_token(client):
    preview = client.post("/api/setup/totp-preview").json()
    code = pyotp.TOTP(preview["secret"]).now()

    dup_resp = client.post(
        "/api/setup/restore",
        json={
            "kdfParams": {
                "algorithm": "PBKDF2-SHA256",
                "iterations": 600000,
                "salt": "c2FsdDEyMzQ1Njc4OTA=",
            },
            "authKey": "restored-auth-key",
            "recoveryAuthKey": "restored-recovery-auth-key",
            "wrappedVaultKeyPassphrase": {"v": 1, "iv": "aXYx", "ct": "Y3Qx"},
            "wrappedVaultKeyRecovery": {"v": 1, "iv": "aXYy", "ct": "Y3Qy"},
            "setupToken": preview["setupToken"],
            "totpCode": code,
            "items": [
                {
                    "id": "11111111-1111-4111-8111-111111111111",
                    "kind": "note",
                    "revision": 1,
                    "payload": {"v": 1, "iv": "aXY=", "ct": "Y3Q="},
                },
                {
                    "id": "11111111-1111-4111-8111-111111111111",
                    "kind": "note",
                    "revision": 1,
                    "payload": {"v": 1, "iv": "aXY=", "ct": "Y3Q="},
                },
            ],
        },
    )
    assert dup_resp.status_code == 422

    expired_token = sign_ephemeral_token(
        client.app.state.settings.server_secret,
        "setup-totp",
        {"secret": preview["secret"]},
        ttl_seconds=-1,
    )
    exp_resp = client.post(
        "/api/setup",
        json={
            "kdfParams": {
                "algorithm": "PBKDF2-SHA256",
                "iterations": 600000,
                "salt": "c2FsdDEyMzQ1Njc4OTA=",
            },
            "authKey": "client-derived-auth-key-base64",
            "recoveryAuthKey": "client-derived-recovery-auth-key-base64",
            "wrappedVaultKeyPassphrase": {"v": 1, "iv": "aXYx", "ct": "Y3Qx"},
            "wrappedVaultKeyRecovery": {"v": 1, "iv": "aXYy", "ct": "Y3Qy"},
            "setupToken": expired_token,
            "totpCode": code,
        },
    )
    assert exp_resp.status_code == 400
    assert client.get("/api/status").json()["setupCompleted"] is False


def test_get_client_ip_respects_trust_proxy(tmp_path):
    untrusted_settings = load_settings(
        {"DATA_DIR": str(tmp_path / "u"), "TRUST_PROXY": "false", "COOKIE_SECURE": "false"}
    )
    trusted_settings = load_settings(
        {"DATA_DIR": str(tmp_path / "t"), "TRUST_PROXY": "true", "COOKIE_SECURE": "false"}
    )

    def _make_request(headers: list[tuple[bytes, bytes]]) -> Request:
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/api/health",
            "headers": headers,
            "client": ("127.0.0.1", 12345),
        }
        return Request(scope)

    req_with_xff = _make_request([(b"x-forwarded-for", b"203.0.113.9, 10.0.0.1")])
    assert get_client_ip(req_with_xff, untrusted_settings) == "127.0.0.1"
    assert get_client_ip(req_with_xff, trusted_settings) == "203.0.113.9"

    req_empty_xff = _make_request([(b"x-forwarded-for", b"   ")])
    assert get_client_ip(req_empty_xff, trusted_settings) == "127.0.0.1"


def test_require_session_validates_cookie_expiry_and_updates_last_seen(tmp_path):
    settings = load_settings({"DATA_DIR": str(tmp_path), "COOKIE_SECURE": "false"})
    app: FastAPI = create_app(settings)

    @app.get("/api/protected-check")
    def protected_check(session: dict = Depends(require_session)):
        return session

    with TestClient(app) as tc:
        assert tc.get("/api/protected-check").status_code == 401
        tc.cookies.set("vault_session", "nonexistent-token")
        assert tc.get("/api/protected-check").status_code == 401

        preview = tc.post("/api/setup/totp-preview").json()
        code = pyotp.TOTP(preview["secret"]).now()
        spaced_code = f"{code[:3]} {code[3:]}"
        setup_resp = tc.post(
            "/api/setup",
            json={
                "kdfParams": {
                    "algorithm": "PBKDF2-SHA256",
                    "iterations": 600000,
                    "salt": "c2FsdDEyMzQ1Njc4OTA=",
                },
                "authKey": "auth-key",
                "recoveryAuthKey": "rec-key",
                "wrappedVaultKeyPassphrase": {"v": 1, "iv": "aXYx", "ct": "Y3Qx"},
                "wrappedVaultKeyRecovery": {"v": 1, "iv": "aXYy", "ct": "Y3Qy"},
                "setupToken": preview["setupToken"],
                "totpCode": spaced_code,
            },
        )
        assert setup_resp.status_code == 200

        ok_resp = tc.get("/api/protected-check")
        assert ok_resp.status_code == 200
        session_id = ok_resp.json()["id"]

        # Force session expiration and verify 401 + row cleanup
        conn = get_connection(settings.db_path)
        try:
            expired_iso = format_utc_iso(utc_now() - timedelta(minutes=5))
            with conn:
                conn.execute(
                    "UPDATE sessions SET expires_at = ? WHERE id = ?",
                    (expired_iso, session_id),
                )
        finally:
            conn.close()

        assert tc.get("/api/protected-check").status_code == 401
        conn = get_connection(settings.db_path)
        try:
            remaining = conn.execute(
                "SELECT COUNT(*) FROM sessions WHERE id = ?", (session_id,)
            ).fetchone()[0]
            assert remaining == 0
        finally:
            conn.close()

        # Verify non-API route gets CSP/nosniff/no-referrer without no-store
        non_api = tc.get("/nonexistent-page")
        assert non_api.status_code == 404
        assert "script-src 'self'" in non_api.headers["content-security-policy"]
        assert non_api.headers["x-content-type-options"] == "nosniff"
        assert non_api.headers["referrer-policy"] == "no-referrer"
        assert "cache-control" not in non_api.headers

