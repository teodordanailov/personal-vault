"""Application semantic version resolution from environment or git tags."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Mapping
from pathlib import Path

DEFAULT_FALLBACK_VERSION = "v0.0.0-dev"
_DEFAULT_REPO_ROOT = Path(__file__).resolve().parent.parent


def resolve_app_version(
    env: Mapping[str, str] | None = None,
    repo_root: Path | None = None,
) -> str:
    """Resolve the application SemVer string from APP_VERSION env or git tags.

    Priority:
    1. Non-empty APP_VERSION environment variable (used in Docker builds).
    2. `git describe --tags --always` executed in the repository root.
    3. Fallback `v0.0.0-dev` when neither is available.
    """
    source_env = os.environ if env is None else env
    raw_env = source_env.get("APP_VERSION")
    if raw_env is not None and raw_env.strip():
        return raw_env.strip()

    cwd = _DEFAULT_REPO_ROOT if repo_root is None else repo_root
    try:
        result = subprocess.run(
            ["git", "describe", "--tags", "--always"],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return DEFAULT_FALLBACK_VERSION

    tag = result.stdout.strip()
    if result.returncode == 0 and tag:
        return tag
    return DEFAULT_FALLBACK_VERSION
