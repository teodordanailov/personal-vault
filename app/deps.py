"""Shared FastAPI dependencies, session helpers, and client IP resolution."""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request, Response, status

from app.config import Settings
from app.db import get_connection
from app.security import generate_session_token, hash_session_token

SESSION_COOKIE_NAME = "vault_session"


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def format_utc_iso(dt: datetime) -> str:
    """Format a UTC datetime consistently with SQLite millisecond ISO-8601 strings."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_utc_iso(raw: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp string into an aware datetime."""
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_settings(request: Request) -> Settings:
    """Return runtime Settings stored on the FastAPI application state."""
    return request.app.state.settings


def get_db(settings: Settings = Depends(get_settings)) -> Iterator[sqlite3.Connection]:
    """Open and yield a SQLite WAL connection for the current request."""
    conn = get_connection(settings.db_path)
    try:
        yield conn
    finally:
        conn.close()


def get_client_ip(request: Request, settings: Settings = Depends(get_settings)) -> str:
    """Resolve client IP, ignoring X-Forwarded-For unless trust_proxy is enabled."""
    if settings.trust_proxy:
        forwarded = request.headers.get("x-forwarded-for", "")
        first_hop = forwarded.split(",")[0].strip()
        if first_hop:
            return first_hop
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def create_session_record(conn: sqlite3.Connection, ttl_hours: int) -> tuple[str, str]:
    """Insert a new session row within the caller's active transaction."""
    raw_token, token_hash = generate_session_token()
    session_id = str(uuid.uuid4())
    now = utc_now()
    now_iso = format_utc_iso(now)
    expires_iso = format_utc_iso(now + timedelta(hours=ttl_hours))
    conn.execute(
        """
        INSERT INTO sessions (id, token_hash, created_at, expires_at, last_seen_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (session_id, token_hash, now_iso, expires_iso, now_iso),
    )
    return raw_token, session_id


def set_session_cookie(response: Response, raw_token: str, settings: Settings) -> None:
    """Set the HttpOnly SameSite=Strict session cookie on the response."""
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite="strict",
        secure=settings.cookie_secure,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )


def clear_session_cookie(response: Response, settings: Settings) -> None:
    """Expire the vault_session cookie on the response."""
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="strict",
        secure=settings.cookie_secure,
    )


def delete_session_by_cookie(request: Request, db: sqlite3.Connection) -> None:
    """Delete the session row matching the incoming vault_session cookie, if any."""
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        return
    token_hash = hash_session_token(raw_token)
    with db:
        db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))


def get_active_session(request: Request, db: sqlite3.Connection) -> dict | None:
    """Validate the vault_session cookie against a non-expired sessions row."""
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        return None

    token_hash = hash_session_token(raw_token)
    row = db.execute(
        """
        SELECT id, token_hash, created_at, expires_at, last_seen_at
        FROM sessions
        WHERE token_hash = ?
        """,
        (token_hash,),
    ).fetchone()
    if row is None:
        return None

    now = utc_now()
    if parse_utc_iso(row["expires_at"]) <= now:
        with db:
            db.execute("DELETE FROM sessions WHERE id = ?", (row["id"],))
        return None

    now_iso = format_utc_iso(now)
    with db:
        db.execute(
            "UPDATE sessions SET last_seen_at = ? WHERE id = ?",
            (now_iso, row["id"]),
        )
    return {
        "id": row["id"],
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
        "last_seen_at": now_iso,
    }


def require_session(
    request: Request,
    db: sqlite3.Connection = Depends(get_db),
) -> dict:
    """Require a valid active session or raise HTTP 401."""
    session = get_active_session(request, db)
    if session is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    return session
