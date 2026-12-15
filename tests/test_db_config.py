import os
import sqlite3
import stat

import pytest

from app.config import load_settings
from app.db import get_connection, init_db


def test_auto_generates_server_secret_with_0600_permissions(tmp_path):
    settings = load_settings({"DATA_DIR": str(tmp_path)})
    secret_file = tmp_path / ".server-secret"
    assert secret_file.exists()
    assert stat.S_IMODE(os.stat(secret_file).st_mode) == 0o600
    assert len(settings.server_secret) >= 32
    settings_again = load_settings({"DATA_DIR": str(tmp_path)})
    assert settings_again.server_secret == settings.server_secret


def test_load_settings_defaults_and_overrides(tmp_path):
    settings = load_settings({"DATA_DIR": str(tmp_path)})
    assert settings.data_dir == tmp_path
    assert settings.db_path == tmp_path / "vault.db"
    assert settings.port == 8000
    assert settings.trust_proxy is False
    assert settings.cookie_secure is True
    assert settings.session_ttl_hours == 24

    custom = load_settings({
        "DATA_DIR": str(tmp_path),
        "SERVER_SECRET": "explicit-secret-value-for-testing",
        "PORT": "9000",
        "TRUST_PROXY": "true",
        "COOKIE_SECURE": "false",
        "SESSION_TTL_HOURS": "12",
    })
    assert custom.server_secret == b"explicit-secret-value-for-testing"
    assert custom.port == 9000
    assert custom.trust_proxy is True
    assert custom.cookie_secure is False
    assert custom.session_ttl_hours == 12


def test_rejects_empty_server_secret_file(tmp_path):
    secret_file = tmp_path / ".server-secret"
    secret_file.write_text("", encoding="utf-8")
    with pytest.raises(ValueError):
        load_settings({"DATA_DIR": str(tmp_path)})

    secret_file.write_text("   \n\t ", encoding="utf-8")
    with pytest.raises(ValueError):
        load_settings({"DATA_DIR": str(tmp_path)})


def test_rejects_empty_or_whitespace_server_secret_env(tmp_path):
    with pytest.raises(ValueError):
        load_settings({"DATA_DIR": str(tmp_path), "SERVER_SECRET": ""})

    with pytest.raises(ValueError):
        load_settings({"DATA_DIR": str(tmp_path), "SERVER_SECRET": "   \t\n"})


def test_init_db_enables_wal_and_enforces_single_vault_config_row(tmp_path):
    db_path = tmp_path / "vault.db"
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert mode.lower() == "wal"
        fk = conn.execute("PRAGMA foreign_keys").fetchone()[0]
        assert fk == 1

        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert {"vault_config", "sessions", "encrypted_items", "auth_attempts"}.issubset(tables)

        conn.execute("INSERT INTO vault_config (id, setup_completed) VALUES (1, 0)")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO vault_config (id, setup_completed) VALUES (2, 0)")
    finally:
        conn.close()
