"""Authentication tests: registration, login, profile, password change."""

import pytest


def test_register_success(client, app_id):
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": "newuser@example.com", "password": "password123456"},
        headers={"X-App-Id": app_id},
    )
    assert resp.status_code == 201
    body = resp.get_json()
    assert body["user"]["email"] == "newuser@example.com"
    assert body["user"]["is_verified"] is False
    assert body["email_verification_required"] is True


def test_register_weak_password(client, app_id):
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": "weak@example.com", "password": "short"},
        headers={"X-App-Id": app_id},
    )
    assert resp.status_code == 400


def test_register_duplicate_email(client, app_id):
    client.post(
        "/api/v1/auth/register",
        json={"email": "dup@example.com", "password": "password123456"},
        headers={"X-App-Id": app_id},
    )
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": "dup@example.com", "password": "password123456"},
        headers={"X-App-Id": app_id},
    )
    assert resp.status_code == 409


def test_login_success(client, app_id):
    client.post(
        "/api/v1/auth/register",
        json={"email": "login@example.com", "password": "password123456"},
        headers={"X-App-Id": app_id},
    )
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "login@example.com", "password": "password123456"},
        headers={"X-App-Id": app_id},
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert "access_token" in body["tokens"]
    assert "refresh_token" in body["tokens"]
    assert body["tokens"]["access_token_expires_in"] > 0


def test_login_invalid_credentials(client, app_id):
    client.post(
        "/api/v1/auth/register",
        json={"email": "bad@example.com", "password": "password123456"},
        headers={"X-App-Id": app_id},
    )
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "bad@example.com", "password": "wrongpassword"},
        headers={"X-App-Id": app_id},
    )
    assert resp.status_code == 401

    # Unknown email also returns 401 (no enumeration)
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "nonexistent@example.com", "password": "password123456"},
        headers={"X-App-Id": app_id},
    )
    assert resp.status_code == 401


def test_get_me(client, app_id, auth_headers):
    headers, user_id, _ = auth_headers
    resp = client.get("/api/v1/users/me", headers=headers)
    assert resp.status_code == 200
    assert resp.get_json()["id"] == user_id


def test_get_me_unauthorized(client):
    resp = client.get("/api/v1/users/me")
    assert resp.status_code == 401


def test_update_profile(client, app_id, auth_headers):
    headers, user_id, _ = auth_headers
    resp = client.patch(
        "/api/v1/users/me",
        json={"email": "updated@example.com"},
        headers=headers,
    )
    assert resp.status_code == 200
    assert resp.get_json()["email"] == "updated@example.com"


def test_change_password(client, app_id, auth_headers):
    headers, user_id, _ = auth_headers
    resp = client.post(
        "/api/v1/users/me/change-password",
        json={"current_password": "password123456", "new_password": "newpassword123456"},
        headers=headers,
    )
    assert resp.status_code == 200

    # Old password no longer works
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "tester@example.com", "password": "password123456"},
        headers={"X-App-Id": app_id},
    )
    assert resp.status_code == 401

    # New password works
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "tester@example.com", "password": "newpassword123456"},
        headers={"X-App-Id": app_id},
    )
    assert resp.status_code == 200

    # Wrong current password rejected
    resp = client.post(
        "/api/v1/users/me/change-password",
        json={"current_password": "nope", "new_password": "anotherpassword123456"},
        headers=headers,
    )
    assert resp.status_code == 401


def test_delete_account(client, app_id, auth_headers):
    headers, user_id, _ = auth_headers
    resp = client.delete("/api/v1/users/me", headers=headers)
    assert resp.status_code == 200

    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "tester@example.com", "password": "newpassword123456"},
        headers={"X-App-Id": app_id},
    )
    assert resp.status_code == 401
