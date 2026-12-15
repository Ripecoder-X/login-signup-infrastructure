"""Multi-application tests."""

import pytest


def test_create_application_returns_secret_once(client):
    resp = client.post(
        "/api/v1/applications",
        json={"name": "Test App"},
    )
    assert resp.status_code == 201
    body = resp.get_json()
    assert body["client_id"]
    assert body["client_secret"]  # returned once
    assert body["name"] == "Test App"

    resp2 = client.post(
        "/api/v1/applications",
        json={"name": "Test App 2"},
    )
    assert resp2.status_code == 201


def test_create_application_duplicate_name(client):
    client.post("/api/v1/applications", json={"name": "Dup App"})
    resp = client.post("/api/v1/applications", json={"name": "Dup App"})
    assert resp.status_code == 409


def test_list_applications(client, auth_headers):
    headers, _, _ = auth_headers
    client.post("/api/v1/applications", json={"name": "App One"})
    client.post("/api/v1/applications", json={"name": "App Two"})
    resp = client.get("/api/v1/applications", headers=headers)
    assert resp.status_code == 200
    assert len(resp.get_json()) >= 2


def test_application_isolation(client, app_id, auth_headers):
    """Registering under a nonexistent application id is rejected."""
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": "other@example.com", "password": "password123456"},
        headers={"X-App-Id": "does-not-exist-client-id"},
    )
    assert resp.status_code == 404


def test_rotate_secret(client, auth_headers):
    headers, _, _ = auth_headers
    client.post("/api/v1/applications", json={"name": "Rotate App"})
    apps = client.get("/api/v1/applications", headers=headers).get_json()
    app_rec = next(a for a in apps if a["name"] == "Rotate App")
    resp = client.post(
        f"/api/v1/applications/{app_rec['id']}/rotate-secret", headers=headers
    )
    assert resp.status_code == 200
    assert resp.get_json()["client_secret"]
