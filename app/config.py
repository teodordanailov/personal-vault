"""Environment configuration and server secret management."""

from __future__ import annotations

import os
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    """Runtime settings for the vault server."""

    data_dir: Path
    db_path: Path
    server_secret: bytes
    port: int
    trust_proxy: bool
    cookie_secure: bool
    session_ttl_hours: int


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _load_or_create_server_secret(secret_path: Path) -> bytes:
    """Read the persisted server secret or atomically create one with 0600 mode."""
    if secret_path.exists():
        existing = secret_path.read_bytes().strip()
        if existing:
            return existing

    generated = secrets.token_urlsafe(32).encode("ascii")
    try:
        fd = os.open(secret_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return secret_path.read_bytes().strip()

    try:
        # Enforce 0600 regardless of process umask.
        os.fchmod(fd, 0o600)
        os.write(fd, generated)
        os.fsync(fd)
    finally:
        os.close(fd)
    return generated


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    """Load Settings from the given environment mapping (or os.environ)."""
    source = os.environ if env is None else env
    data_dir = Path(source.get("DATA_DIR") or "./data")
    data_dir.mkdir(parents=True, exist_ok=True)

    raw_secret = (source.get("SERVER_SECRET") or "").strip()
    if raw_secret:
        server_secret = raw_secret.encode("utf-8")
    else:
        server_secret = _load_or_create_server_secret(data_dir / ".server-secret")

    raw_cookie_secure = source.get("COOKIE_SECURE")
    cookie_secure = (
        True
        if raw_cookie_secure is None
        else raw_cookie_secure.strip().lower() != "false"
    )

    return Settings(
        data_dir=data_dir,
        db_path=data_dir / "vault.db",
        server_secret=server_secret,
        port=int(source.get("PORT") or "8000"),
        trust_proxy=_parse_bool(source.get("TRUST_PROXY"), default=False),
        cookie_secure=cookie_secure,
        session_ttl_hours=int(source.get("SESSION_TTL_HOURS") or "24"),
    )
