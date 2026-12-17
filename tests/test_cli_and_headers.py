"""Tests for host CLI commands (reset-2fa, snapshot) and forced 2FA reset gating."""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys

import pyotp
import pytest

from app.cli import run_reset_2fa, run_snapshot


def test_cli_reset_2fa_and_snapshot(setup_client, tmp_path):
    client, ctx = setup_client
    settings = ctx["settings"]

    # Create a note before host 2FA reset
    item_id = "55555555-5555-4555-8555-555555555555"
    assert (
        client.put(
            f"/api/vault/items/{item_id}",
            json={"kind": "note", "expectedRevision": 0, "payload": {"v": 1, "iv": "aXY=", "ct": "Y3Q="}},
        ).status_code
        == 200
    )

    run_reset_2fa(settings)

    # All existing sessions must have been cleared by reset-2fa
    assert client.get("/api/status").json()["authenticated"] is False
    assert client.get("/api/vault/bundle").status_code == 401

    # Login with authKey alone succeeds and flags totpResetRequired
    r = client.post("/api/auth/login", json={"authKey": ctx["auth_key"]})
    assert r.status_code == 200 and r.json()["totpResetRequired"] is True

    # All vault routes except /2fa/rotate/start and /2fa/rotate/confirm are blocked with 403
    assert client.get("/api/vault/bundle").status_code == 403
    assert (
        client.put(
            f"/api/vault/items/{item_id}",
            json={"kind": "note", "expectedRevision": 1, "payload": {"v": 1, "iv": "aXY=", "ct": "Y3Q="}},
        ).status_code
        == 403
    )
    assert client.delete(f"/api/vault/items/{item_id}").status_code == 403
    assert (
        client.post(
            "/api/vault/passphrase",
            json={
                "currentAuthKey": ctx["auth_key"],
                "kdfParams": {"algorithm": "PBKDF2-SHA256", "iterations": 600000, "salt": "c2FsdA=="},
                "newAuthKey": "other",
                "newWrappedVaultKeyPassphrase": {"v": 1, "iv": "aXY=", "ct": "Y3Q="},
            },
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/vault/2fa/backup-codes",
            json={"authKey": ctx["auth_key"], "backupCode": ctx["backup_codes"][0]},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/vault/backup/import",
            json={"authKey": ctx["auth_key"], "items": []},
        ).status_code
        == 403
    )

    # Forced reset still checks authKey on rotate/start
    assert (
        client.post("/api/vault/2fa/rotate/start", json={"authKey": "wrong-key"}).status_code
        == 401
    )

    # Rotate start succeeds without TOTP/backup code when totpResetRequired == 1
    start = client.post("/api/vault/2fa/rotate/start", json={"authKey": ctx["auth_key"]})
    assert start.status_code == 200
    new_secret = start.json()["secret"]

    confirm = client.post(
        "/api/vault/2fa/rotate/confirm",
        json={
            "rotateToken": start.json()["rotateToken"],
            "totpCode": pyotp.TOTP(new_secret).now(),
        },
    )
    assert confirm.status_code == 200 and len(confirm.json()["backupCodes"]) == 8

    # Vault bundle is now accessible again and CSP/no-store headers are present
    bundle = client.get("/api/vault/bundle")
    assert bundle.status_code == 200
    assert bundle.headers["cache-control"] == "no-store"
    assert "script-src 'self'" in bundle.headers["content-security-policy"]
    assert len(bundle.json()["items"]) == 1

    # Snapshot creates a clean SQLite backup and refuses to overwrite an existing file
    snap = tmp_path / "backup.db"
    run_snapshot(settings, snap)
    assert snap.exists()
    conn = sqlite3.connect(snap)
    try:
        assert conn.execute("SELECT setup_completed FROM vault_config WHERE id = 1").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM encrypted_items").fetchone()[0] == 1
    finally:
        conn.close()

    with pytest.raises(FileExistsError):
        run_snapshot(settings, snap)


def test_cli_module_entrypoint_executes_subcommands(setup_client, tmp_path):
    _, ctx = setup_client
    env = {**os.environ, "DATA_DIR": str(ctx["settings"].data_dir)}

    snap = tmp_path / "cli-snapshot.db"
    res_snap = subprocess.run(
        [sys.executable, "-m", "app.cli", "snapshot", str(snap)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_snap.returncode == 0, res_snap.stderr
    assert snap.exists()

    res_reset = subprocess.run(
        [sys.executable, "-m", "app.cli", "reset-2fa"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_reset.returncode == 0, res_reset.stderr


def test_static_and_index_cache_control_headers(client):
    index = client.get("/")
    assert index.status_code == 200
    assert index.headers.get("cache-control") == "no-cache"

    for path in (
        "/static/js/main.js",
        "/static/js/ui/editor.js",
        "/static/css/editor.css",
    ):
        resp = client.get(path)
        assert resp.status_code == 200, f"Unexpected status for {path}"
        assert resp.headers.get("cache-control") == "no-cache", f"Missing no-cache on {path}"
        etag = resp.headers.get("etag")
        assert etag, f"Expected ETag header for revalidation on {path}"

        revalidated = client.get(path, headers={"If-None-Match": etag})
        assert revalidated.status_code == 304, f"Expected 304 on ETag revalidation for {path}"
        assert revalidated.headers.get("cache-control") == "no-cache"

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.headers.get("cache-control") == "no-store"
