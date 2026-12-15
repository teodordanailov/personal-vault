"""Server-side cryptographic helpers, ephemeral tokens, session tokens, and rate limiting."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import secrets
import sqlite3
import time

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet

_PASSWORD_HASHER = PasswordHasher()

RATE_LIMIT_MAX_FAILURES = 5
RATE_LIMIT_BASE_LOCKOUT_SECONDS = 15 * 60
RATE_LIMIT_WINDOW_SECONDS = 15 * 60
RATE_LIMIT_MAX_EXPONENT = 5


def hash_secret(value: str) -> str:
    """Hash a high-entropy auth key or backup code with Argon2id."""
    return _PASSWORD_HASHER.hash(value)


def verify_secret(stored_hash: str, value: str) -> bool:
    """Verify a secret against a stored Argon2id hash."""
    if not stored_hash or not value:
        return False
    try:
        return _PASSWORD_HASHER.verify(stored_hash, value)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def _fernet_from_secret(secret: bytes) -> Fernet:
    digest = hashlib.sha256(secret).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_server_text(secret: bytes, plaintext: str) -> str:
    """Encrypt server-managed text (such as a TOTP secret) with Fernet."""
    return _fernet_from_secret(secret).encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_server_text(secret: bytes, token: str) -> str:
    """Decrypt Fernet-protected server text."""
    return _fernet_from_secret(secret).decrypt(token.encode("ascii")).decode("utf-8")


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def sign_ephemeral_token(
    secret: bytes,
    purpose: str,
    payload: dict,
    ttl_seconds: int,
) -> str:
    """Create an HMAC-SHA256 signed token with an explicit purpose and expiry."""
    envelope = {
        "purpose": purpose,
        "exp": time.time() + ttl_seconds,
        "payload": payload,
    }
    raw = json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode("utf-8")
    body_b64 = _b64url_encode(raw)
    sig = hmac.new(secret, body_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{body_b64}.{_b64url_encode(sig)}"


def verify_ephemeral_token(secret: bytes, purpose: str, token: str) -> dict:
    """Verify signature, purpose, and expiration of an ephemeral token."""
    if not isinstance(token, str) or not token.isascii():
        raise ValueError("Invalid token format")

    parts = token.split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ValueError("Invalid token format")

    body_b64, sig_b64 = parts
    expected_sig = _b64url_encode(
        hmac.new(secret, body_b64.encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig_b64, expected_sig):
        raise ValueError("Invalid token signature")

    try:
        envelope = json.loads(_b64url_decode(body_b64).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("Malformed token payload") from exc

    if envelope.get("purpose") != purpose:
        raise ValueError("Invalid token purpose")

    if float(envelope.get("exp", 0.0)) < time.time():
        raise ValueError("Token expired")

    payload = envelope.get("payload")
    if not isinstance(payload, dict):
        raise ValueError("Invalid token payload")
    return payload


def generate_session_token() -> tuple[str, str]:
    """Generate a random session token and its SHA-256 hex digest."""
    raw_token = secrets.token_urlsafe(32)
    return raw_token, hash_session_token(raw_token)


def hash_session_token(raw_token: str) -> str:
    """Compute the SHA-256 hex digest of a raw session token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def check_rate_limit(
    conn: sqlite3.Connection,
    key: str,
    now: float | None = None,
) -> tuple[bool, int]:
    """Return (allowed, retry_after_seconds) for the given rate-limit key."""
    ts = time.time() if now is None else float(now)
    row = conn.execute(
        "SELECT locked_until FROM auth_attempts WHERE key = ?",
        (key,),
    ).fetchone()
    if row is None or row["locked_until"] is None:
        return True, 0

    locked_until = float(row["locked_until"])
    if locked_until <= ts:
        return True, 0

    retry_after = max(1, int(math.ceil(locked_until - ts)))
    return False, retry_after


def record_auth_failure(
    conn: sqlite3.Connection,
    key: str,
    now: float | None = None,
) -> int:
    """Record an authentication failure and apply progressive lockout after 5 failures."""
    ts = time.time() if now is None else float(now)
    row = conn.execute(
        "SELECT failed_count, locked_until, updated_at FROM auth_attempts WHERE key = ?",
        (key,),
    ).fetchone()

    if row is None:
        new_count = 1
        locked_until: float | None = None
    else:
        prev_count = int(row["failed_count"])
        prev_locked = row["locked_until"]
        prev_updated = float(row["updated_at"])

        # Reset stale attempt counters after a quiet window past any lockout.
        stale_unlocked = prev_locked is None and (ts - prev_updated) > RATE_LIMIT_WINDOW_SECONDS
        stale_locked = (
            prev_locked is not None and (ts - float(prev_locked)) > RATE_LIMIT_WINDOW_SECONDS
        )
        if stale_unlocked or stale_locked:
            new_count = 1
            locked_until = None
        else:
            new_count = prev_count + 1
            if new_count >= RATE_LIMIT_MAX_FAILURES:
                exponent = min(new_count - RATE_LIMIT_MAX_FAILURES, RATE_LIMIT_MAX_EXPONENT)
                duration = RATE_LIMIT_BASE_LOCKOUT_SECONDS * (2**exponent)
                prev_lock_val = float(prev_locked) if prev_locked is not None else 0.0
                locked_until = max(prev_lock_val, ts + duration)
            else:
                locked_until = None

    with conn:
        conn.execute(
            """
            INSERT INTO auth_attempts (key, failed_count, locked_until, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
                failed_count = excluded.failed_count,
                locked_until = excluded.locked_until,
                updated_at = excluded.updated_at
            """,
            (key, new_count, locked_until, ts),
        )

    return new_count


def clear_auth_failures(conn: sqlite3.Connection, key: str) -> None:
    """Clear stored authentication failures for a key after a successful login."""
    with conn:
        conn.execute("DELETE FROM auth_attempts WHERE key = ?", (key,))
