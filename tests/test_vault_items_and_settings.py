"""Tests for authenticated vault CRUD, optimistic concurrency, settings rotation, and backup import."""

from __future__ import annotations

import time
import uuid

import pyotp
from fastapi.testclient import TestClient


def _fresh_totp_code(secret: str) -> str:
    """Return a TOTP code after waiting if needed to ensure a fresh unused step."""
    now = time.time()
    if now % 30 > 28.5:
        time.sleep(30.2 - (now % 30))
    return pyotp.TOTP(secret).now()


def test_vault_routes_require_authentication(client):
    item_id = str(uuid.uuid4())
    assert client.get("/api/vault/bundle").status_code == 401
    assert (
        client.put(
            f"/api/vault/items/{item_id}",
            json={"kind": "note", "expectedRevision": 0, "payload": {"v": 1, "iv": "aXY=", "ct": "Y3Q="}},
        ).status_code
        == 401
    )
    assert client.delete(f"/api/vault/items/{item_id}").status_code == 401
    assert (
        client.post(
            "/api/vault/2fa/rotate/start",
            json={"authKey": "anything", "totpCode": "000000"},
        ).status_code
        == 401
    )


def test_put_item_rejects_stale_revision_with_409(setup_client):
    client, _ = setup_client
    item_id = "22222222-2222-4222-8222-222222222222"

    r1 = client.put(
        f"/api/vault/items/{item_id}",
        json={"kind": "note", "expectedRevision": 0, "payload": {"v": 1, "iv": "aXYx", "ct": "Y3Qx"}},
    )
    assert r1.status_code == 200
    assert r1.json()["revision"] == 1
    assert r1.json()["id"] == item_id
    assert r1.json()["kind"] == "note"

    r2 = client.put(
        f"/api/vault/items/{item_id}",
        json={"kind": "note", "expectedRevision": 1, "payload": {"v": 1, "iv": "aXYy", "ct": "Y3Qy"}},
    )
    assert r2.status_code == 200
    assert r2.json()["revision"] == 2

    r_stale = client.put(
        f"/api/vault/items/{item_id}",
        json={"kind": "note", "expectedRevision": 1, "payload": {"v": 1, "iv": "aXYz", "ct": "Y3Qz"}},
    )
    assert r_stale.status_code == 409
    assert r_stale.json()["currentRevision"] == 2

    # Non-existent item with expectedRevision != 0 must conflict
    missing_id = "99999999-9999-4999-8999-999999999999"
    r_missing = client.put(
        f"/api/vault/items/{missing_id}",
        json={"kind": "note", "expectedRevision": 1, "payload": {"v": 1, "iv": "aXY=", "ct": "Y3Q="}},
    )
    assert r_missing.status_code == 409
    assert r_missing.json()["currentRevision"] == 0

    # Invalid UUID must return 422
    r_bad_uuid = client.put(
        "/api/vault/items/not-a-uuid",
        json={"kind": "note", "expectedRevision": 0, "payload": {"v": 1, "iv": "aXY=", "ct": "Y3Q="}},
    )
    assert r_bad_uuid.status_code == 422


def test_bundle_and_delete_item_lifecycle(setup_client):
    client, ctx = setup_client
    note_id = "11111111-1111-4111-8111-111111111111"
    folder_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

    assert (
        client.put(
            f"/api/vault/items/{folder_id}",
            json={"kind": "folder", "expectedRevision": 0, "payload": {"v": 1, "iv": "Zm9s", "ct": "ZGF0"}},
        ).status_code
        == 200
    )
    assert (
        client.put(
            f"/api/vault/items/{note_id}",
            json={"kind": "note", "expectedRevision": 0, "payload": {"v": 1, "iv": "bm90", "ct": "ZGF0"}},
        ).status_code
        == 200
    )

    bundle = client.get("/api/vault/bundle")
    assert bundle.status_code == 200
    data = bundle.json()
    assert data["kdfParams"]["iterations"] == 600000
    assert data["wrappedVaultKeyPassphrase"] == ctx["wrapped_pass"]
    assert {item["id"] for item in data["items"]} == {note_id, folder_id}

    del_resp = client.delete(f"/api/vault/items/{note_id}")
    assert del_resp.status_code == 200 and del_resp.json() == {"ok": True}

    bundle_after = client.get("/api/vault/bundle").json()
    assert [item["id"] for item in bundle_after["items"]] == [folder_id]


def test_passphrase_change_rotates_credentials_and_invalidates_other_sessions(setup_client):
    client, ctx = setup_client
    old_cookie = client.cookies.get("vault_session")
    assert old_cookie

    # Login on a second device to create a second session
    with TestClient(client.app) as other_device:
        login_other = other_device.post(
            "/api/auth/login",
            json={"authKey": ctx["auth_key"], "backupCode": ctx["backup_codes"][6]},
        )
        assert login_other.status_code == 200
        assert other_device.get("/api/status").json()["authenticated"] is True

        # Wrong currentAuthKey must fail
        r_bad = client.post(
            "/api/vault/passphrase",
            json={
                "currentAuthKey": "wrong-current-key",
                "kdfParams": {"algorithm": "PBKDF2-SHA256", "iterations": 600000, "salt": "bmV3c2FsdA=="},
                "newAuthKey": "new-auth-key",
                "newWrappedVaultKeyPassphrase": {"v": 1, "iv": "bmV3aXY=", "ct": "bmV3Y3Q="},
            },
        )
        assert r_bad.status_code == 401

        new_kdf = {"algorithm": "PBKDF2-SHA256", "iterations": 600000, "salt": "bmV3c2FsdA=="}
        new_wrapped = {"v": 1, "iv": "bmV3aXY=", "ct": "bmV3Y3Q="}
        r_ok = client.post(
            "/api/vault/passphrase",
            json={
                "currentAuthKey": ctx["auth_key"],
                "kdfParams": new_kdf,
                "newAuthKey": "new-auth-key",
                "newWrappedVaultKeyPassphrase": new_wrapped,
            },
        )
        assert r_ok.status_code == 200 and r_ok.json() == {"ok": True}

        # Current session stays authenticated; other session is invalidated
        assert client.get("/api/status").json()["authenticated"] is True
        assert other_device.get("/api/status").json()["authenticated"] is False

    # Old authKey rejected, new authKey accepted
    client.post("/api/auth/logout")
    assert (
        client.post(
            "/api/auth/login",
            json={"authKey": ctx["auth_key"], "backupCode": ctx["backup_codes"][7]},
        ).status_code
        == 401
    )
    r_login = client.post(
        "/api/auth/login",
        json={"authKey": "new-auth-key", "backupCode": ctx["backup_codes"][7]},
    )
    assert r_login.status_code == 200
    assert r_login.json()["kdfParams"] == new_kdf
    assert r_login.json()["wrappedVaultKeyPassphrase"] == new_wrapped


def test_2fa_rotate_accepts_backup_code_when_phone_lost(setup_client):
    client, ctx = setup_client

    # Bad authKey or missing second factor fails
    assert (
        client.post(
            "/api/vault/2fa/rotate/start",
            json={"authKey": "wrong-key", "backupCode": ctx["backup_codes"][4]},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/vault/2fa/rotate/start",
            json={"authKey": ctx["auth_key"]},
        ).status_code
        == 401
    )

    start = client.post(
        "/api/vault/2fa/rotate/start",
        json={"authKey": ctx["auth_key"], "backupCode": ctx["backup_codes"][4]},
    )
    assert start.status_code == 200
    start_body = start.json()
    new_secret = start_body["secret"]
    assert start_body["qrSvgDataUri"].startswith("data:image/svg+xml;base64,")
    assert start_body["otpauthUri"].startswith("otpauth://totp/")

    # Invalid TOTP code during confirm fails without finalizing rotation
    bad_confirm = client.post(
        "/api/vault/2fa/rotate/confirm",
        json={"rotateToken": start_body["rotateToken"], "totpCode": "000000"},
    )
    assert bad_confirm.status_code == 400

    confirm = client.post(
        "/api/vault/2fa/rotate/confirm",
        json={
            "rotateToken": start_body["rotateToken"],
            "totpCode": _fresh_totp_code(new_secret),
        },
    )
    assert confirm.status_code == 200
    new_backup_codes = confirm.json()["backupCodes"]
    assert confirm.json()["ok"] is True
    assert len(new_backup_codes) == 8

    # Replaying the same rotateToken must fail
    time.sleep(0.05)
    replay = client.post(
        "/api/vault/2fa/rotate/confirm",
        json={
            "rotateToken": start_body["rotateToken"],
            "totpCode": pyotp.TOTP(new_secret).now(),
        },
    )
    assert replay.status_code in (400, 401)

    # Old backup code no longer works; new backup code works
    client.post("/api/auth/logout")
    assert (
        client.post(
            "/api/auth/login",
            json={"authKey": ctx["auth_key"], "backupCode": ctx["backup_codes"][5]},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/auth/login",
            json={"authKey": ctx["auth_key"], "backupCode": new_backup_codes[0]},
        ).status_code
        == 200
    )


def test_regenerate_backup_codes_replaces_existing_codes(setup_client):
    client, ctx = setup_client

    r_bad = client.post(
        "/api/vault/2fa/backup-codes",
        json={"authKey": ctx["auth_key"], "totpCode": "000000"},
    )
    assert r_bad.status_code == 401

    r_ok = client.post(
        "/api/vault/2fa/backup-codes",
        json={"authKey": ctx["auth_key"], "backupCode": ctx["backup_codes"][0]},
    )
    assert r_ok.status_code == 200
    fresh_codes = r_ok.json()["backupCodes"]
    assert r_ok.json()["ok"] is True
    assert len(fresh_codes) == 8

    client.post("/api/auth/logout")
    assert (
        client.post(
            "/api/auth/login",
            json={"authKey": ctx["auth_key"], "backupCode": ctx["backup_codes"][1]},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/auth/login",
            json={"authKey": ctx["auth_key"], "backupCode": fresh_codes[0]},
        ).status_code
        == 200
    )


def test_backup_import_rolls_back_atomically_on_invalid_payload(setup_client):
    client, ctx = setup_client
    item_id = "33333333-3333-4333-8333-333333333333"
    assert (
        client.put(
            f"/api/vault/items/{item_id}",
            json={"kind": "note", "expectedRevision": 0, "payload": {"v": 1, "iv": "aXY=", "ct": "Y3Q="}},
        ).status_code
        == 200
    )

    r_bad = client.post(
        "/api/vault/backup/import",
        json={
            "authKey": ctx["auth_key"],
            "items": [
                {
                    "id": "not-a-uuid",
                    "kind": "invalid",
                    "revision": 1,
                    "payload": {"v": 1, "iv": "", "ct": ""},
                }
            ],
        },
    )
    assert r_bad.status_code == 422

    # Wrong authKey also preserves existing items
    r_unauth = client.post(
        "/api/vault/backup/import",
        json={"authKey": "wrong-auth-key", "items": []},
    )
    assert r_unauth.status_code == 401

    bundle = client.get("/api/vault/bundle").json()
    assert len(bundle["items"]) == 1 and bundle["items"][0]["id"] == item_id

    # Valid import atomically replaces existing items
    new_id = "44444444-4444-4444-8444-444444444444"
    r_good = client.post(
        "/api/vault/backup/import",
        json={
            "authKey": ctx["auth_key"],
            "items": [
                {
                    "id": new_id,
                    "kind": "note",
                    "revision": 3,
                    "payload": {"v": 1, "iv": "aXY5", "ct": "Y3Q5"},
                }
            ],
        },
    )
    assert r_good.status_code == 200 and r_good.json()["ok"] is True
    bundle_after = client.get("/api/vault/bundle").json()
    assert len(bundle_after["items"]) == 1
    assert bundle_after["items"][0]["id"] == new_id
    assert bundle_after["items"][0]["revision"] == 3


def test_vault_credential_routes_enforce_rate_limiting(setup_client):
    client, ctx = setup_client

    # Obtain a valid rotateToken first so we can verify /2fa/rotate/confirm also enforces 429
    start = client.post(
        "/api/vault/2fa/rotate/start",
        json={"authKey": ctx["auth_key"], "backupCode": ctx["backup_codes"][0]},
    )
    assert start.status_code == 200
    rotate_token = start.json()["rotateToken"]
    new_secret = start.json()["secret"]

    # 5 consecutive failed checks across credential/2FA-verifying vault routes (with spoofed XFF)
    assert (
        client.post(
            "/api/vault/passphrase",
            json={
                "currentAuthKey": "wrong-key",
                "kdfParams": {"algorithm": "PBKDF2-SHA256", "iterations": 600000, "salt": "bmV3c2FsdA=="},
                "newAuthKey": "new-key",
                "newWrappedVaultKeyPassphrase": {"v": 1, "iv": "bmV3aXY=", "ct": "bmV3Y3Q="},
            },
            headers={"X-Forwarded-For": "10.0.0.1"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/vault/2fa/rotate/start",
            json={"authKey": ctx["auth_key"], "totpCode": "000000"},
            headers={"X-Forwarded-For": "10.0.0.2"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/vault/2fa/rotate/confirm",
            json={"rotateToken": rotate_token, "totpCode": "000000"},
            headers={"X-Forwarded-For": "10.0.0.3"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/vault/2fa/backup-codes",
            json={"authKey": ctx["auth_key"], "totpCode": "000000"},
            headers={"X-Forwarded-For": "10.0.0.4"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/vault/backup/import",
            json={"authKey": "wrong-key", "items": []},
            headers={"X-Forwarded-For": "10.0.0.5"},
        ).status_code
        == 401
    )

    # All 5 credential/2FA-verifying routes must now reject even valid payloads with 429 + Retry-After
    locked_responses = [
        client.post(
            "/api/vault/passphrase",
            json={
                "currentAuthKey": ctx["auth_key"],
                "kdfParams": {"algorithm": "PBKDF2-SHA256", "iterations": 600000, "salt": "bmV3c2FsdA=="},
                "newAuthKey": "new-key",
                "newWrappedVaultKeyPassphrase": {"v": 1, "iv": "bmV3aXY=", "ct": "bmV3Y3Q="},
            },
            headers={"X-Forwarded-For": "10.0.0.99"},
        ),
        client.post(
            "/api/vault/2fa/rotate/start",
            json={"authKey": ctx["auth_key"], "backupCode": ctx["backup_codes"][1]},
            headers={"X-Forwarded-For": "10.0.0.99"},
        ),
        client.post(
            "/api/vault/2fa/rotate/confirm",
            json={"rotateToken": rotate_token, "totpCode": pyotp.TOTP(new_secret).now()},
            headers={"X-Forwarded-For": "10.0.0.99"},
        ),
        client.post(
            "/api/vault/2fa/backup-codes",
            json={"authKey": ctx["auth_key"], "backupCode": ctx["backup_codes"][1]},
            headers={"X-Forwarded-For": "10.0.0.99"},
        ),
        client.post(
            "/api/vault/backup/import",
            json={"authKey": ctx["auth_key"], "items": []},
            headers={"X-Forwarded-For": "10.0.0.99"},
        ),
    ]
    for resp in locked_responses:
        assert resp.status_code == 429
        assert int(resp.headers["retry-after"]) > 0
