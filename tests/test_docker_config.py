"""Tests validating Docker packaging, environment templates, and README documentation."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_dockerfile_is_python_only_non_root_with_healthcheck():
    df = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "python:3.12-slim" in df
    assert "node" not in df.lower()
    assert "npm" not in df.lower()
    assert "USER vault" in df
    assert "ARG VAULT_UID=1000" in df
    assert "ARG VAULT_GID=1000" in df
    assert '--uid "${VAULT_UID}"' in df
    assert '--gid "${VAULT_GID}"' in df
    assert "HEALTHCHECK" in df
    assert "/api/health" in df
    assert "urllib.request" in df
    assert "app.main:app" in df
    assert "EXPOSE 8000" in df
    assert "DATA_DIR=/data" in df


def test_compose_and_readme_document_data_volume_and_https():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert ":/data" in compose
    assert "unless-stopped" in compose
    assert "127.0.0.1:" in compose

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "HTTPS" in readme
    assert "reset-2fa" in readme
    assert "snapshot" in readme
    assert ".vault.json" in readme
    assert "COOKIE_SECURE" in readme
    assert "chown 1000:1000 data" in readme
    assert "VAULT_UID" in readme
    assert "X-Forwarded-For $remote_addr" in readme
    assert "$proxy_add_x_forwarded_for" not in readme


def test_env_example_documents_all_config_vars():
    env_example = (ROOT / ".env.example").read_text(encoding="utf-8")
    for var in (
        "DATA_DIR",
        "PORT",
        "SERVER_SECRET",
        "TRUST_PROXY",
        "COOKIE_SECURE",
        "SESSION_TTL_HOURS",
    ):
        assert var in env_example
    assert "COOKIE_SECURE=true" in env_example


def test_dockerignore_excludes_sensitive_and_dev_paths():
    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    for pattern in (".venv", ".git", "data", "tests", ".env", ".superpowers"):
        assert pattern in dockerignore
