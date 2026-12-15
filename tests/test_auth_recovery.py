import pyotp
from fastapi.testclient import TestClient

from app.db import get_connection
from app.security import sign_ephemeral_token


def test_login_logout_and_backup_code_login(setup_client):
    client, ctx = setup_client
    client.post("/api/auth/logout")
    assert client.get("/api/status").json()["authenticated"] is False
    params = client.get("/api/auth/params").json()
    assert params["kdfParams"]["iterations"] == 600000

    # Login with TOTP
    code = pyotp.TOTP(ctx["totp_secret"]).now()
    r = client.post("/api/auth/login", json={"authKey": ctx["auth_key"], "totpCode": code})
    assert r.status_code == 200
    assert r.json()["wrappedVaultKeyPassphrase"] == ctx["wrapped_pass"]
    assert r.json()["totpResetRequired"] is False
    assert r.json()["kdfParams"]["iterations"] == 600000
    assert client.get("/api/status").json()["authenticated"] is True

    # Replay same TOTP code immediately must fail
    client.post("/api/auth/logout")
    r_replay = client.post("/api/auth/login", json={"authKey": ctx["auth_key"], "totpCode": code})
    assert r_replay.status_code == 401

    # Login with single-use backup code succeeds once, fails second time
    r_bk = client.post(
        "/api/auth/login",
        json={"authKey": ctx["auth_key"], "backupCode": ctx["backup_codes"][0]},
    )
    assert r_bk.status_code == 200
    client.post("/api/auth/logout")
    r_bk2 = client.post(
        "/api/auth/login",
        json={"authKey": ctx["auth_key"], "backupCode": ctx["backup_codes"][0]},
    )
    assert r_bk2.status_code == 401


def test_rate_limit_ignores_spoofed_xff_when_trust_proxy_disabled(setup_client):
    client, ctx = setup_client
    client.post("/api/auth/logout")
    for i in range(5):
        r = client.post(
            "/api/auth/login",
            json={"authKey": "wrong-key", "totpCode": "000000"},
            headers={"X-Forwarded-For": f"10.0.0.{i}"},
        )
        assert r.status_code == 401
    blocked = client.post(
        "/api/auth/login",
        json={"authKey": ctx["auth_key"], "backupCode": ctx["backup_codes"][1]},
        headers={"X-Forwarded-For": "10.0.0.99"},
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) > 0


def test_recovery_key_resets_master_passphrase(setup_client):
    client, ctx = setup_client
    old_session_cookie = client.cookies.get("vault_session")
    assert old_session_cookie

    # Use a second client representing another device holding the pre-recovery session
    with TestClient(client.app) as other_device:
        other_device.cookies.set("vault_session", old_session_cookie)
        assert other_device.get("/api/status").json()["authenticated"] is True

        client.post("/api/auth/logout")
        r1 = client.post(
            "/api/auth/recover/verify",
            json={
                "recoveryAuthKey": ctx["recovery_auth_key"],
                "backupCode": ctx["backup_codes"][2],
            },
        )
        assert r1.status_code == 200
        body = r1.json()
        assert body["wrappedVaultKeyRecovery"] == ctx["wrapped_rec"]
        assert body["recoveryToken"]

        r2 = client.post(
            "/api/auth/recover/complete",
            json={
                "recoveryToken": body["recoveryToken"],
                "kdfParams": {
                    "algorithm": "PBKDF2-SHA256",
                    "iterations": 600000,
                    "salt": "bmV3c2FsdA==",
                },
                "newAuthKey": "new-master-auth-key",
                "newWrappedVaultKeyPassphrase": {"v": 1, "iv": "bmV3aXY=", "ct": "bmV3Y3Q="},
            },
        )
        assert r2.status_code == 200
        assert client.get("/api/status").json()["authenticated"] is True
        # Old sessions must have been invalidated
        assert other_device.get("/api/status").json()["authenticated"] is False

        # Replaying the same recoveryToken must fail
        r2_replay = client.post(
            "/api/auth/recover/complete",
            json={
                "recoveryToken": body["recoveryToken"],
                "kdfParams": {
                    "algorithm": "PBKDF2-SHA256",
                    "iterations": 600000,
                    "salt": "bmV3c2FsdDI=",
                },
                "newAuthKey": "another-auth-key",
                "newWrappedVaultKeyPassphrase": {"v": 1, "iv": "bmV3aXYy", "ct": "bmV3Y3Qy"},
            },
        )
        assert r2_replay.status_code == 401

        client.post("/api/auth/logout")
        r_old = client.post(
            "/api/auth/login",
            json={"authKey": ctx["auth_key"], "backupCode": ctx["backup_codes"][3]},
        )
        assert r_old.status_code == 401
        r_new = client.post(
            "/api/auth/login",
            json={"authKey": "new-master-auth-key", "backupCode": ctx["backup_codes"][3]},
        )
        assert r_new.status_code == 200


def test_auth_params_404_before_setup(client):
    r = client.get("/api/auth/params")
    assert r.status_code == 404


def test_forced_totp_reset_login_skips_2fa_and_flags_status(setup_client):
    client, ctx = setup_client
    conn = get_connection(ctx["settings"].db_path)
    try:
        with conn:
            conn.execute("UPDATE vault_config SET totp_reset_required = 1 WHERE id = 1")
    finally:
        conn.close()

    client.post("/api/auth/logout")

    # Wrong authKey still fails even during forced 2FA reset
    r_bad = client.post("/api/auth/login", json={"authKey": "wrong-key"})
    assert r_bad.status_code == 401

    # Valid authKey without TOTP/backup code succeeds and flags totpResetRequired
    r_ok = client.post("/api/auth/login", json={"authKey": ctx["auth_key"]})
    assert r_ok.status_code == 200
    body = r_ok.json()
    assert body["totpResetRequired"] is True
    assert body["wrappedVaultKeyPassphrase"] == ctx["wrapped_pass"]
    assert body["kdfParams"]["iterations"] == 600000

    status_after_reset = client.get("/api/status").json()
    assert status_after_reset["setupCompleted"] is True
    assert status_after_reset["authenticated"] is True
    assert status_after_reset["totpResetRequired"] is True
    assert isinstance(status_after_reset["version"], str) and status_after_reset["version"]


def test_login_requires_second_factor_and_does_not_consume_totp_on_bad_auth_key(setup_client):
    client, ctx = setup_client
    client.post("/api/auth/logout")

    # Missing TOTP and backup code must fail
    r_missing = client.post("/api/auth/login", json={"authKey": ctx["auth_key"]})
    assert r_missing.status_code == 401

    # Wrong authKey with valid TOTP must fail without burning the TOTP step
    code = pyotp.TOTP(ctx["totp_secret"]).now()
    r_wrong_key = client.post("/api/auth/login", json={"authKey": "wrong-key", "totpCode": code})
    assert r_wrong_key.status_code == 401

    r_valid = client.post("/api/auth/login", json={"authKey": ctx["auth_key"], "totpCode": code})
    assert r_valid.status_code == 200


def test_recovery_endpoints_enforce_rate_limits(setup_client):
    client, ctx = setup_client
    client.post("/api/auth/logout")

    for _ in range(5):
        r = client.post(
            "/api/auth/recover/verify",
            json={"recoveryAuthKey": "wrong-recovery-key", "totpCode": "000000"},
        )
        assert r.status_code == 401

    r_blocked = client.post(
        "/api/auth/recover/verify",
        json={"recoveryAuthKey": ctx["recovery_auth_key"], "backupCode": ctx["backup_codes"][4]},
    )
    assert r_blocked.status_code == 429
    assert int(r_blocked.headers["retry-after"]) > 0


def test_recover_complete_rejects_bad_token_and_rate_limits(setup_client):
    client, ctx = setup_client
    client.post("/api/auth/logout")

    expired_token = sign_ephemeral_token(
        ctx["settings"].server_secret,
        "recover-passphrase",
        {"scope": "recover-passphrase"},
        ttl_seconds=-1,
    )
    bad_tokens = ["tampered.token", expired_token, "not-even-two-parts", "a.b", "x.y"]
    for tok in bad_tokens:
        r = client.post(
            "/api/auth/recover/complete",
            json={
                "recoveryToken": tok,
                "kdfParams": {"algorithm": "PBKDF2-SHA256", "iterations": 600000, "salt": "c2FsdA=="},
                "newAuthKey": "new-key",
                "newWrappedVaultKeyPassphrase": {"v": 1, "iv": "aXY=", "ct": "Y3Q="},
            },
        )
        assert r.status_code == 401

    r_blocked = client.post(
        "/api/auth/recover/complete",
        json={
            "recoveryToken": "still-blocked.token",
            "kdfParams": {"algorithm": "PBKDF2-SHA256", "iterations": 600000, "salt": "c2FsdA=="},
            "newAuthKey": "new-key",
            "newWrappedVaultKeyPassphrase": {"v": 1, "iv": "aXY=", "ct": "Y3Q="},
        },
    )
    assert r_blocked.status_code == 429
    assert int(r_blocked.headers["retry-after"]) > 0
