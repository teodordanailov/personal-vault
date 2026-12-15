"""Host CLI utilities for out-of-band 2FA reset and consistent SQLite snapshots."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from app.config import Settings, load_settings
from app.db import get_connection
from app.deps import format_utc_iso, utc_now


def run_reset_2fa(settings: Settings) -> None:
    """Require TOTP re-enrollment on next login and invalidate all active sessions."""
    if not settings.db_path.exists():
        raise FileNotFoundError(f"Vault database not found at {settings.db_path}")

    conn = get_connection(settings.db_path)
    try:
        now_iso = format_utc_iso(utc_now())
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT setup_completed FROM vault_config WHERE id = 1").fetchone()
        if row is None or row["setup_completed"] != 1:
            conn.rollback()
            raise RuntimeError("Vault setup has not been completed")

        conn.execute(
            "UPDATE vault_config SET totp_reset_required = 1, updated_at = ? WHERE id = 1",
            (now_iso,),
        )
        conn.execute("DELETE FROM sessions")
        conn.commit()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        raise
    finally:
        conn.close()


def run_snapshot(settings: Settings, dest: Path) -> None:
    """Create a consistent standalone SQLite snapshot using VACUUM INTO."""
    if not settings.db_path.exists():
        raise FileNotFoundError(f"Vault database not found at {settings.db_path}")

    dest_path = Path(dest).resolve()
    if dest_path.exists():
        raise FileExistsError(f"Snapshot destination already exists: {dest_path}")

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    conn = get_connection(settings.db_path)
    try:
        conn.execute("VACUUM INTO ?", (str(dest_path),))
    finally:
        conn.close()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli",
        description="Personal vault host administration CLI",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser(
        "reset-2fa",
        help="Force TOTP 2FA re-enrollment on next login and clear active sessions",
    )
    snap_parser = subparsers.add_parser(
        "snapshot",
        help="Write a consistent SQLite snapshot using VACUUM INTO",
    )
    snap_parser.add_argument("dest_path", type=Path, help="Destination file path for the snapshot")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for host administration commands."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    settings = load_settings()

    try:
        if args.command == "reset-2fa":
            run_reset_2fa(settings)
            print("2FA reset flagged; all active sessions invalidated.")
        elif args.command == "snapshot":
            run_snapshot(settings, args.dest_path)
            print(f"Snapshot created at {Path(args.dest_path).resolve()}")
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
