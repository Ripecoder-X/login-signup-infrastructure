"""Session and token management tests."""

import pytest


def test_login_creates_session(client, app_id, auth_headers):
    headers, _, _ = auth_headers
    resp = client.get("/api/v1/sessions", headers=headers)
    assert resp.status_code == 200
    sessions = resp.get_json()
    assert len(sessions) >= 1


def test_revoke_session(client, app_id, auth_headers):
    headers, _, _ = auth_headers
    resp = client.get("/api/v1/sessions", headers=headers)
    sessions = resp.get_json()
    sid = sessions[0]["id"]

    resp = client.delete(f"/api/v1/sessions/{sid}", headers=headers)
    assert resp.status_code == 200

    resp = client.get("/api/v1/sessions", headers=headers)
    remaining = resp.get_json()
    revoked = [s for s in remaining if s["id"] == sid]
    assert len(revoked) == 1
    assert revoked[0]["is_revoked"] is True


def test_revoke_all_sessions(client, app_id, auth_headers):
    headers, _, _ = auth_headers
    resp = client.delete("/api/v1/sessions", headers=headers)
    assert resp.status_code == 200
    assert resp.get_json()["revoked"] >= 1

    resp = client.get("/api/v1/sessions", headers=headers)
    assert all(s["is_revoked"] is True for s in resp.get_json())


def test_refresh_token_rotation(client, app_id):
    client.post(
        "/api/v1/auth/register",
        json={"email": "rotate@example.com", "password": "password123456"},
        headers={"X-App-Id": app_id},
    )
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "rotate@example.com", "password": "password123456"},
        headers={"X-App-Id": app_id},
    )
    rt1 = login.get_json()["tokens"]["refresh_token"]
    sid1 = login.get_json()["session_id"]

    # Rotate
    resp = client.post("/api/v1/auth/refresh", json={"refresh_token": rt1})
    assert resp.status_code == 200
    rt2 = resp.get_json()["tokens"]["refresh_token"]
    sid2 = resp.get_json()["session_id"]
    assert rt2 != rt1
    assert sid2 != sid1

    # Old refresh token should now be revoked (reuse detection)
    resp = client.post("/api/v1/auth/refresh", json={"refresh_token": rt1})
    assert resp.status_code == 401

    # New refresh token still works
    resp = client.post("/api/v1/auth/refresh", json={"refresh_token": rt2})
    assert resp.status_code == 200


def test_refresh_invalid_token(client):
    resp = client.post("/api/v1/auth/refresh", json={"refresh_token": "not-a-token"})
    assert resp.status_code == 401


def test_access_token_required_for_protected_routes(client):
    for method, path in [("get", "/api/v1/users/me"), ("get", "/api/v1/sessions")]:
        resp = getattr(client, method)(path)
        assert resp.status_code == 401
