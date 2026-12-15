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


def _read_nonempty_secret_file(secret_path: Path) -> bytes:
    existing = secret_path.read_bytes().strip()
    if not existing:
        raise ValueError(f"Server secret file {secret_path} must not be empty")
    return existing


def _load_or_create_server_secret(secret_path: Path) -> bytes:
    """Read the persisted server secret or atomically create one with 0600 mode."""
    if secret_path.exists():
        return _read_nonempty_secret_file(secret_path)

    generated = secrets.token_urlsafe(32).encode("ascii")
    tmp_path = secret_path.with_name(
        f".server-secret.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    )
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        # Enforce 0600 regardless of process umask before publishing via os.link.
        os.fchmod(fd, 0o600)
        written = 0
        while written < len(generated):
            written += os.write(fd, generated[written:])
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            os.unlink(tmp_path)
        except FileNotFoundError:
            pass
        raise
    os.close(fd)

    try:
        os.link(tmp_path, secret_path)
    except FileExistsError:
        return _read_nonempty_secret_file(secret_path)
    finally:
        try:
            os.unlink(tmp_path)
        except FileNotFoundError:
            pass
    return generated


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    """Load Settings from the given environment mapping (or os.environ)."""
    source = os.environ if env is None else env
    data_dir = Path(source.get("DATA_DIR") or "./data")
    data_dir.mkdir(parents=True, exist_ok=True)

    if "SERVER_SECRET" in source and source["SERVER_SECRET"] is not None:
        raw_secret = source["SERVER_SECRET"].strip()
        if not raw_secret:
            raise ValueError("SERVER_SECRET must not be empty")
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
