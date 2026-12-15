import time

import pyotp
import pytest

from app.db import get_connection, init_db
from app.security import (
    check_rate_limit,
    clear_auth_failures,
    decrypt_server_text,
    encrypt_server_text,
    generate_session_token,
    hash_secret,
    hash_session_token,
    record_auth_failure,
    sign_ephemeral_token,
    verify_ephemeral_token,
    verify_secret,
)
from app.totp import (
    build_totp_qr_svg_data_uri,
    consume_backup_code,
    generate_backup_codes,
    generate_totp_secret,
    verify_totp_code,
)


def test_argon2_hash_and_fernet_roundtrip():
    h = hash_secret("derived-auth-key")
    assert verify_secret(h, "derived-auth-key") is True
    assert verify_secret(h, "wrong-key") is False
    assert verify_secret("not-a-valid-hash", "derived-auth-key") is False

    secret = b"0" * 32
    enc = encrypt_server_text(secret, "JBSWY3DPEHPK3PXP")
    assert enc != "JBSWY3DPEHPK3PXP"
    assert decrypt_server_text(secret, enc) == "JBSWY3DPEHPK3PXP"


def test_ephemeral_and_session_tokens():
    secret = b"s" * 32
    token = sign_ephemeral_token(secret, "setup-totp", {"secret": "ABC"}, ttl_seconds=60)
    payload = verify_ephemeral_token(secret, "setup-totp", token)
    assert payload == {"secret": "ABC"}

    with pytest.raises(ValueError):
        verify_ephemeral_token(secret, "wrong-purpose", token)

    with pytest.raises(ValueError):
        verify_ephemeral_token(b"x" * 32, "setup-totp", token)

    expired = sign_ephemeral_token(secret, "setup-totp", {"secret": "ABC"}, ttl_seconds=-1)
    with pytest.raises(ValueError):
        verify_ephemeral_token(secret, "setup-totp", expired)

    raw_session, session_hash = generate_session_token()
    assert len(raw_session) >= 32
    assert len(session_hash) == 64
    assert hash_session_token(raw_session) == session_hash


def test_non_ascii_totp_and_ephemeral_token_do_not_raise_typeerror():
    secret = generate_totp_secret()
    assert verify_totp_code(secret, "١٢٣٤٥٦", None) == (False, None)

    token_secret = b"s" * 32
    with pytest.raises(ValueError):
        verify_ephemeral_token(token_secret, "setup-totp", "abc.ä")


def test_totp_normalizes_spaces_and_blocks_replay():
    secret = generate_totp_secret()
    qr = build_totp_qr_svg_data_uri(secret)
    assert qr.startswith("data:image/svg+xml;base64,")
    now = 1_700_000_100.0
    raw_code = pyotp.TOTP(secret).at(int(now))
    spaced_code = f"{raw_code[:3]} {raw_code[3:]}"
    ok, step = verify_totp_code(secret, spaced_code, last_used_step=None, now=now)
    assert ok is True and step is not None
    ok_replay, _ = verify_totp_code(secret, raw_code, last_used_step=step, now=now)
    assert ok_replay is False

    # Previous 30s step is accepted if not already used or superseded
    prev_code = pyotp.TOTP(secret).at(int(now) - 30)
    ok_prev, prev_step = verify_totp_code(secret, prev_code, last_used_step=None, now=now)
    assert ok_prev is True and prev_step == step - 1

    # Earlier step <= last_used_step is rejected
    ok_old_replay, _ = verify_totp_code(secret, prev_code, last_used_step=step, now=now)
    assert ok_old_replay is False


def test_backup_codes_single_use_and_rate_limit_lockout(tmp_path):
    plain, hashes = generate_backup_codes(8)
    assert len(plain) == 8 and len(hashes) == 8
    assert all("-" in code and len(code) == 9 for code in plain)

    ok, remaining = consume_backup_code(hashes, plain[0].lower().replace("-", ""))
    assert ok is True and len(remaining) == 7
    ok2, _ = consume_backup_code(remaining, plain[0])
    assert ok2 is False

    db_path = tmp_path / "vault.db"
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        t0 = 1_700_000_000.0
        for _ in range(5):
            record_auth_failure(conn, "127.0.0.1", now=t0)
        allowed, retry_after = check_rate_limit(conn, "127.0.0.1", now=t0 + 1)
        assert allowed is False and retry_after > 0

        # Lockout expires after 15 minutes
        allowed_after, _ = check_rate_limit(conn, "127.0.0.1", now=t0 + 901)
        assert allowed_after is True

        # Additional failure triggers longer progressive lockout
        record_auth_failure(conn, "127.0.0.1", now=t0 + 902)
        allowed_prog, retry_prog = check_rate_limit(conn, "127.0.0.1", now=t0 + 903)
        assert allowed_prog is False and retry_prog > 900

        clear_auth_failures(conn, "127.0.0.1")
        allowed2, _ = check_rate_limit(conn, "127.0.0.1", now=t0 + 904)
        assert allowed2 is True
    finally:
        conn.close()
