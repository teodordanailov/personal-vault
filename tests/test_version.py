"""Tests for SemVer resolution from git tags and APP_VERSION env."""

import subprocess

from fastapi.testclient import TestClient

from app.config import load_settings
from app.main import create_app
from app.version import DEFAULT_FALLBACK_VERSION, resolve_app_version


def test_resolve_app_version_prefers_env_override(tmp_path):
    assert resolve_app_version(env={"APP_VERSION": "v2.3.4"}, repo_root=tmp_path) == "v2.3.4"
    assert resolve_app_version(env={"APP_VERSION": "  v0.9.1  "}, repo_root=tmp_path) == "v0.9.1"


def test_resolve_app_version_reads_git_tag(tmp_path):
    subprocess.run(["git", "init", "-b", "main"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)
    (tmp_path / "file.txt").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "add", "file.txt"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "tag", "-a", "v1.2.3", "-m", "Release v1.2.3"], cwd=tmp_path, check=True)

    assert resolve_app_version(env={}, repo_root=tmp_path) == "v1.2.3"


def test_resolve_app_version_falls_back_outside_git_repo(tmp_path):
    assert resolve_app_version(env={}, repo_root=tmp_path) == DEFAULT_FALLBACK_VERSION


def test_health_and_status_expose_app_version(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_VERSION", "v0.4.2")
    settings = load_settings({"DATA_DIR": str(tmp_path), "COOKIE_SECURE": "false"})
    app = create_app(settings)
    with TestClient(app) as client:
        assert client.get("/api/health").json() == {"ok": True, "version": "v0.4.2"}
        assert client.get("/api/status").json()["version"] == "v0.4.2"
