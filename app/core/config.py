"""Application configuration using Pydantic Settings.

All configuration is sourced from environment variables and a .env file.
Real secrets must never be committed; see .env.example.
"""

from typing import List, Optional

from app.core.exceptions import ConfigurationError
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", case_sensitive=False, extra="ignore")

    # ---- Application ----
    app_name: str = Field(default="auth-infrastructure", description="Application name")
    environment: str = Field(default="development", description="deployment | staging | production")
    debug: bool = Field(default=False, description="Enable debug mode")

    # ---- Security ----
    secret_key: str = Field(description="Secret key for signing tokens and sessions")
    bcrypt_rounds: int = Field(default=14, description="Argon2 cost parameter")

    # ---- Database provider ----
    database_provider: str = Field(default="postgresql", description="postgresql | supabase | firebase")
    database_url: Optional[str] = Field(default=None, description="PostgreSQL/Supabase connection URL")
    supabase_project_ref: Optional[str] = Field(default=None, description="Supabase project reference (used to build DATABASE_URL)")
    supabase_db_password: Optional[str] = Field(default=None, description="Supabase database password")
    firebase_credentials_path: Optional[str] = Field(default=None, description="Path to Firebase service account JSON")

    # ---- Token expiry (seconds) ----
    access_token_expiry: int = Field(default=900, description="Access token lifetime in seconds (15 min)")
    refresh_token_expiry: int = Field(default=604800, description="Refresh token lifetime in seconds (7 days)")
    session_expiry: int = Field(default=604800, description="Session lifetime in seconds (7 days)")
    email_verification_expiry: int = Field(default=86400, description="Email verification token lifetime (24h)")
    password_reset_expiry: int = Field(default=900, description="Password reset token lifetime (15 min)")

    # ---- CORS ----
    cors_origins: str = Field(default="*", description="Comma-separated allowed origins")

    # ---- Rate limiting ----
    rate_limit_enabled: bool = Field(default=True, description="Enable rate limiting")
    rate_limit_auth: str = Field(default="10/minute", description="Rate limit for auth endpoints")
    rate_limit_general: str = Field(default="100/minute", description="General rate limit")

    # ---- Email provider ----
    email_provider: str = Field(default="smtp", description="smtp | log | test")
    smtp_host: Optional[str] = Field(default=None)
    smtp_port: int = Field(default=587)
    smtp_user: Optional[str] = Field(default=None)
    smtp_password: Optional[str] = Field(default=None)
    smtp_use_tls: bool = Field(default=True)
    email_from: str = Field(default="noreply@localhost")
    email_from_name: str = Field(default="Auth Infrastructure")

    # ---- OTP (login two-factor) ----
    otp_check: bool = Field(default=False, description="Require OTP on login when true")
    otp_expiry: int = Field(default=300, description="OTP lifetime in seconds (5 min)")

    # ---- Cookie security ----
    cookie_secure: bool = Field(default=False, description="Set Secure flag on cookies (True in production behind HTTPS)")
    cookie_httponly: bool = Field(default=True)
    cookie_samesite: str = Field(default="Lax", description="Lax | Strict | None")
    cookie_domain: Optional[str] = Field(default=None)

    # ---- Logging ----
    log_level: str = Field(default="INFO")

    # ---- Multi-application ----
    default_app_name: str = Field(default="default", description="Default application name")
    default_app_allowed_origins: str = Field(default="*", description="Default allowed origins for the default app")
    base_url: str = Field(default="http://localhost:8000", description="Base URL for email links")

    @field_validator("environment")
    @classmethod
    def _validate_environment(cls, v: str) -> str:
        allowed = {"development", "staging", "production", "testing"}
        if v not in allowed:
            raise ValueError(f"environment must be one of {allowed}")
        return v

    @field_validator("database_provider")
    @classmethod
    def _validate_provider(cls, v: str) -> str:
        allowed = {"postgresql", "supabase", "firebase"}
        if v not in allowed:
            raise ValueError(f"database_provider must be one of {allowed}")
        return v

    @field_validator("cors_origins")
    @classmethod
    def _parse_cors_origins(cls, v: str) -> List[str]:
        return [o.strip() for o in v.split(",") if o.strip()]

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def cookie_secure_effective(self) -> bool:
        """Force Secure cookies in production unless explicitly disabled."""
        return self.cookie_secure or self.is_production

    @property
    def supabase_database_url(self) -> Optional[str]:
        """Build a Supabase PostgreSQL connection URL from project ref + password.

        Supabase connection string format:
        postgresql+psycopg2://postgres.<project_ref>:<password>@<host>:5432/postgres
        """
        if not self.supabase_project_ref or not self.supabase_db_password:
            return None
        # Supabase hosts the DB at aws-0-<region>.pooler.supabase.com typically,
        # but the simplest reliable form uses the project ref directly.
        return (
            f"postgresql+psycopg2://postgres.{self.supabase_project_ref}:"
            f"{self.supabase_db_password}@"
            f"db.{self.supabase_project_ref}.supabase.co:5432/postgres"
        )


def load_settings() -> Settings:
    """Load and validate settings. Raises ConfigurationError on failure."""
    try:
        return Settings()
    except Exception as exc:  # pydantic ValidationError or env issues
        raise ConfigurationError(f"Invalid configuration: {exc}") from exc
