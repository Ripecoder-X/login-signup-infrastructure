"""Provider factory.

Selects the concrete database provider based on DATABASE_PROVIDER.
"""

from app.core.config import Settings
from app.providers.base import (
    ApplicationProvider,
    AuditProvider,
    RBACProvider,
    RefreshTokenProvider,
    SessionProvider,
    UserProvider,
)
from app.providers.firebase import FirebaseProvider
from app.providers.postgresql import PostgreSQLProvider


def create_provider(settings: Settings):
    """Instantiate the configured provider.

    Returns a composite object implementing UserProvider, SessionProvider,
    RefreshTokenProvider, RBACProvider, AuditProvider, and
    ApplicationProvider.
    """
    provider = settings.database_provider.lower()
    if provider == "postgresql":
        if not settings.database_url:
            from app.core.exceptions import ConfigurationError
            raise ConfigurationError("DATABASE_URL is required when DATABASE_PROVIDER=postgresql")
        return PostgreSQLProvider(settings.database_url, settings=settings)
    if provider == "firebase":
        if not settings.firebase_credentials_path:
            from app.core.exceptions import ConfigurationError
            raise ConfigurationError("FIREBASE_CREDENTIALS_PATH is required when DATABASE_PROVIDER=firebase")
        return FirebaseProvider(settings)
    from app.core.exceptions import ConfigurationError
    raise ConfigurationError(f"Unsupported database provider: {provider}")


__all__ = [
    "create_provider",
    "UserProvider",
    "SessionProvider",
    "RefreshTokenProvider",
    "RBACProvider",
    "AuditProvider",
    "ApplicationProvider",
]
