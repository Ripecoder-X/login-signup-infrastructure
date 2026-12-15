"""Supabase provider adapter.

Supabase is PostgreSQL under the hood, so this adapter builds the Supabase
PostgreSQL connection URL from your Supabase project credentials and delegates
all auth/storage operations to the PostgreSQL provider. No Supabase-specific
SDK is required -- you only need to set ``SUPABASE_PROJECT_REF`` and
``SUPABASE_DB_PASSWORD`` (or the full ``DATABASE_URL``) in ``.env``.
"""

from typing import Optional

from app.core.config import Settings
from app.core.exceptions import ConfigurationError
from app.providers.postgresql import PostgreSQLProvider


class SupabaseProvider(PostgreSQLProvider):
    """PostgreSQL-backed provider configured for Supabase.

    Accepts either a full ``DATABASE_URL`` or builds one from
    ``SUPABASE_PROJECT_REF`` + ``SUPABASE_DB_PASSWORD``.
    """

    def __init__(self, settings: Settings):
        database_url = settings.database_url or settings.supabase_database_url
        if not database_url:
            raise ConfigurationError(
                "Set DATABASE_URL, or SUPABASE_PROJECT_REF + SUPABASE_DB_PASSWORD, "
                "when DATABASE_PROVIDER=supabase"
            )
        super().__init__(database_url, settings=settings)
