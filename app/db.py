"""SQLite WAL connection factory and schema initialization."""

from __future__ import annotations

import sqlite3
from pathlib import Path

_SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS vault_config (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        setup_completed INTEGER NOT NULL DEFAULT 0,
        kdf_params_json TEXT,
        auth_hash TEXT,
        recovery_auth_hash TEXT,
        wrapped_vault_key_passphrase TEXT,
        wrapped_vault_key_recovery TEXT,
        totp_secret_enc TEXT,
        totp_last_used_step INTEGER,
        totp_reset_required INTEGER NOT NULL DEFAULT 0,
        totp_backup_codes_json TEXT,
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
        updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        token_hash TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
        expires_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at)
    """,
    """
    CREATE TABLE IF NOT EXISTS encrypted_items (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL CHECK (kind IN ('note', 'folder')),
        revision INTEGER NOT NULL DEFAULT 1,
        payload TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
        updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS auth_attempts (
        key TEXT PRIMARY KEY,
        failed_count INTEGER NOT NULL DEFAULT 0,
        locked_until REAL,
        updated_at REAL NOT NULL
    )
    """,
)


def get_connection(db_path: Path) -> sqlite3.Connection:
    """Open a SQLite connection configured with WAL mode, foreign keys, and busy timeout."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def init_db(db_path: Path) -> None:
    """Initialize all vault tables and indexes if they do not exist."""
    conn = get_connection(db_path)
    try:
        with conn:
            for statement in _SCHEMA_STATEMENTS:
                conn.execute(statement)
    finally:
        conn.close()
