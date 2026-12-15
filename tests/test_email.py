"""Email verification and password recovery tests."""

from app.services.email_service import TestEmailSender


def test_verify_email_flow(client, app_id, app):
    # Register -> not verified
    client.post(
        "/api/v1/auth/register",
        json={"email": "verify@example.com", "password": "password123456"},
        headers={"X-App-Id": app_id},
    )
    with app.app_context():
        provider = app.provider
        user = provider.get_user_by_email(app_id, "verify@example.com")
        assert user.is_verified is False

        token = provider.create_email_verification_token(app_id, user.id)

    resp = client.post("/api/v1/auth/verify-email", json={"token": token})
    assert resp.status_code == 200

    with app.app_context():
        assert app.provider.get_user_by_id(app_id, user.id).is_verified is True


def test_verify_invalid_token(client, app_id):
    resp = client.post("/api/v1/auth/verify-email", json={"token": "invalid-token"})
    assert resp.status_code == 401


def test_forgot_password(client, app_id, app):
    client.post(
        "/api/v1/auth/register",
        json={"email": "recover@example.com", "password": "password123456"},
        headers={"X-App-Id": app_id},
    )
    resp = client.post(
        "/api/v1/auth/forgot-password", json={"email": "recover@example.com"}
    )
    assert resp.status_code == 200
    resp = client.post(
        "/api/v1/auth/forgot-password", json={"email": "nope@example.com"}
    )
    assert resp.status_code == 200


def test_reset_password_flow(client, app_id, app):
    client.post(
        "/api/v1/auth/register",
        json={"email": "reset@example.com", "password": "password123456"},
        headers={"X-App-Id": app_id},
    )
    with app.app_context():
        provider = app.provider
        user = provider.get_user_by_email(app_id, "reset@example.com")
        token = provider.create_password_reset_token(app_id, user.id)

    # Reset with valid token
    resp = client.post(
        "/api/v1/auth/reset-password",
        json={"token": token, "password": "newpassword123456"},
    )
    assert resp.status_code == 200

    # Login with new password works
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "reset@example.com", "password": "newpassword123456"},
        headers={"X-App-Id": app_id},
    )
    assert resp.status_code == 200

    # Old password no longer works
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "reset@example.com", "password": "password123456"},
        headers={"X-App-Id": app_id},
    )
    assert resp.status_code == 401


def test_reset_invalid_token(client):
    resp = client.post(
        "/api/v1/auth/reset-password",
        json={"token": "invalid-token", "password": "newpassword123456"},
    )
    assert resp.status_code == 401


def test_email_sender_captures_messages(app):
    from app.services.email_service import create_email_sender
    import os
    os.environ["EMAIL_PROVIDER"] = "test"
    # Force re-create sender isn't trivial; instead verify TestEmailSender works
    sender = TestEmailSender()
    sender.send("a@b.com", "Subject", "Body")
    assert len(sender.messages) == 1
    assert sender.messages[0]["to"] == "a@b.com"
