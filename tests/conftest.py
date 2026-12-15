"""Pytest configuration and fixtures.

Tests run against a real PostgreSQL database (auth_infra). Rows are truncated
after every test to keep tests isolated.
"""

import os
from typing import Generator

import pytest
from sqlalchemy import text

os.environ.setdefault("DATABASE_URL", "postgresql+psycopg2://ripecoder:postgres@127.0.0.1:5433/auth_infra")
os.environ.setdefault("SECRET_KEY", "test-secret-key-do-not-use-in-production-min-32-chars")
os.environ.setdefault("ENVIRONMENT", "testing")
os.environ.setdefault("EMAIL_PROVIDER", "test")
os.environ.setdefault("LOG_LEVEL", "WARNING")

from app.main import create_app  # noqa: E402

TABLES = [
    "audit_events",
    "password_reset_tokens",
    "email_verification_tokens",
    "user_roles",
    "role_permissions",
    "sessions",
    "users",
    "roles",
    "permissions",
    "applications",
]


@pytest.fixture(scope="function")
def app() -> Generator:
    from app.extensions.db import dispose_db
    dispose_db()
    application = create_app()
    yield application
    # Clean all tables after each test
    with application.app_context():
        from app.extensions.db import get_engine
        engine = get_engine()
        with engine.begin() as conn:
            for table in TABLES:
                conn.execute(text(f'TRUNCATE TABLE "{table}" RESTART IDENTITY CASCADE'))
        dispose_db()


@pytest.fixture(scope="function")
def client(app) -> Generator:
    yield app.test_client()


@pytest.fixture
def app_id(app) -> str:
    return app.config["APP_ID"]


@pytest.fixture
def auth_headers(client, app_id):
    """Register + login a user, return (headers, user_id, access_token)."""
    client.post(
        "/api/v1/auth/register",
        json={"email": "tester@example.com", "password": "password123456"},
        headers={"X-App-Id": app_id},
    )
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "tester@example.com", "password": "password123456"},
        headers={"X-App-Id": app_id},
    )
    data = resp.get_json()
    token = data["tokens"]["access_token"]
    user_id = data["user"]["id"]
    return {"Authorization": f"Bearer {token}"}, user_id, token
