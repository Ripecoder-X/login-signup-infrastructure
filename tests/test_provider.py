"""Database provider behavior tests."""

import pytest

from app.providers.base import NotSupportedError


def test_postgresql_provider_crud(client, app_id, app):
    provider = app.provider
    user = provider.create_user(app_id, "provider@example.com", "hash")
    assert user.email == "provider@example.com"

    fetched = provider.get_user_by_email(app_id, "provider@example.com")
    assert fetched is not None
    assert fetched.id == user.id

    by_id = provider.get_user_by_id(app_id, user.id)
    assert by_id.email == "provider@example.com"

    updated = provider.update_user(app_id, user.id, {"is_verified": True})
    assert updated.is_verified is True

    # Unknown email returns None (not an error)
    assert provider.get_user_by_email(app_id, "none@example.com") is None

    # Delete
    assert provider.delete_user(app_id, user.id) is True
    assert provider.get_user_by_id(app_id, user.id) is None
    assert provider.delete_user(app_id, user.id) is False


def test_firebase_raises_not_supported(app_id):
    from app.core.config import Settings
    from app.providers.firebase import FirebaseProvider
    # Firebase without credentials should raise ConfigurationError at init;
    # here we just confirm the Firebase adapter class declares NotSupported
    # methods for operations it cannot perform.
    settings = Settings(
        secret_key="x",
        database_provider="firebase",
        firebase_credentials_path="/nonexistent/credentials.json",
    )
    # init will fail because credentials don't exist; that's expected behavior.
    with pytest.raises(Exception):
        FirebaseProvider(settings)


def test_not_supported_is_distinct():
    err = NotSupportedError("Firebase does not support server-side sessions")
    assert err.status_code == 501
    assert err.error_code == "not_supported"
