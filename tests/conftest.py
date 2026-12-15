"""Shared pytest fixtures for vault API tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.config import load_settings
from app.main import create_app


@pytest.fixture
def client(tmp_path):
    """Create an isolated FastAPI TestClient backed by a temporary DATA_DIR."""
    settings = load_settings({"DATA_DIR": str(tmp_path), "COOKIE_SECURE": "false"})
    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client
