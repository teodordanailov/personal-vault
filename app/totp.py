"""TOTP 2FA secret generation, QR rendering, replay-protected verification, and backup codes."""

from __future__ import annotations

import base64
import hmac
import io
import re
import secrets
import time

import pyotp
import segno

from app.security import hash_secret, verify_secret

# Unambiguous uppercase alphanumeric alphabet (excludes 0/O and 1/I/L).
_BACKUP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_STRIP_PATTERN = re.compile(r"[\s-]+")


def _normalize_code(code: str) -> str:
    return _STRIP_PATTERN.sub("", code or "")


def generate_totp_secret() -> str:
    """Generate a random Base32 TOTP secret."""
    return pyotp.random_base32()


def build_totp_qr_svg_data_uri(
    secret: str,
    issuer: str = "Personal vault",
    account: str = "Owner",
) -> str:
    """Render a local base64-encoded SVG data URI QR code for the given TOTP secret."""
    uri = pyotp.TOTP(secret).provisioning_uri(name=account, issuer_name=issuer)
    buf = io.BytesIO()
    segno.make(uri).save(buf, kind="svg", xmldecl=False)
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"


def verify_totp_code(
    secret: str,
    code: str,
    last_used_step: int | None,
    now: float | None = None,
) -> tuple[bool, int | None]:
    """Verify a 6-digit TOTP code across a +-1 step window and reject replayed steps."""
    normalized = _normalize_code(code)
    if len(normalized) != 6 or not normalized.isascii() or not normalized.isdigit():
        return False, None

    ts = time.time() if now is None else float(now)
    totp = pyotp.TOTP(secret)
    interval = totp.interval
    current_step = int(ts) // interval

    matched_step: int | None = None
    for step in (current_step - 1, current_step, current_step + 1):
        expected = totp.at(step * interval)
        if hmac.compare_digest(expected, normalized):
            matched_step = step

    if matched_step is None:
        return False, None

    if last_used_step is not None and matched_step <= last_used_step:
        return False, None

    return True, matched_step


def generate_backup_codes(count: int = 8) -> tuple[list[str], list[str]]:
    """Generate formatted XXXX-XXXX backup codes and their Argon2id hashes."""
    plaintext_codes: list[str] = []
    hashed_codes: list[str] = []
    for _ in range(count):
        raw = "".join(secrets.choice(_BACKUP_ALPHABET) for _ in range(8))
        formatted = f"{raw[:4]}-{raw[4:]}"
        plaintext_codes.append(formatted)
        hashed_codes.append(hash_secret(raw))
    return plaintext_codes, hashed_codes


def consume_backup_code(
    hashed_codes: list[str],
    candidate: str,
) -> tuple[bool, list[str]]:
    """Verify and consume a single-use backup code, returning (matched, remaining_hashes)."""
    normalized = _normalize_code(candidate).upper()
    if not normalized:
        return False, list(hashed_codes)

    for idx, stored_hash in enumerate(hashed_codes):
        if verify_secret(stored_hash, normalized):
            remaining = [h for i, h in enumerate(hashed_codes) if i != idx]
            return True, remaining

    return False, list(hashed_codes)
