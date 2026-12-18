"""Authentication business logic.

Orchestrates UserProvider + TokenService + PasswordService. Contains no
database-specific code; all persistence goes through provider interfaces.
"""

from datetime import datetime, timezone
from typing import Optional, Tuple

from app.core.config import Settings
from app.core.exceptions import (
    ConflictError,
    NotFoundError,
    UnauthorizedError,
    ValidationError,
)
from app.core.security import PasswordService, TokenService
from app.providers.base import (
    ApplicationProvider,
    AuditProvider,
    RefreshTokenProvider,
    SessionProvider,
    UserProvider,
)


class AuthenticationService:
    def __init__(
        self,
        settings: Settings,
        user_provider: UserProvider,
        session_provider: SessionProvider,
        refresh_provider: RefreshTokenProvider,
        audit_provider: AuditProvider,
        password_service: PasswordService,
        token_service: TokenService,
    ):
        self._settings = settings
        self._users = user_provider
        self._sessions = session_provider
        self._refresh_tokens = refresh_provider
        self._audit = audit_provider
        self._password = password_service
        self._tokens = token_service

    # ------------------------------------------------------------------ #
    # Registration
    # ------------------------------------------------------------------ #
    def register(self, app_id: str, email: str, password: str, ip_address: Optional[str] = None) -> dict:
        email = email.strip().lower()
        if not email or not password:
            raise ValidationError("Email and password are required")
        if len(password) < 8:
            raise ValidationError("Password must be at least 8 characters")

        password_hash = self._password.hash(password)
        try:
            user = self._users.create_user(app_id=app_id, email=email, password_hash=password_hash)
        except ConflictError:
            # Generic message to avoid account enumeration
            raise ConflictError("Email already registered")

        self._audit.store_event(app_id=app_id, user_id=user.id, event_type="user.registered",
                                description="User registered", ip_address=ip_address)
        return {"user": self._user_summary(user), "email_verification_required": not user.is_verified}

    # ------------------------------------------------------------------ #
    # Login
    # ------------------------------------------------------------------ #
    def login(self, app_id: str, email: str, password: str, user_agent: Optional[str],
              ip_address: Optional[str]) -> dict:
        email = email.strip().lower()
        user = self._users.get_user_by_email(app_id, email)
        if user is None:
            raise UnauthorizedError(
                "No account found with this email address",
                error_code="account_not_found",
                details={"email": email, "can_register": True},
            )
        if not user.is_active:
            raise UnauthorizedError("Account is inactive")
        if not self._password.verify(password, user.password_hash or ""):
            self._audit.store_event(app_id=app_id, user_id=user.id, event_type="login.failed",
                                    description="Failed login attempt", ip_address=ip_address)
            raise UnauthorizedError("Invalid password")

        # Create session
        session = self._sessions.create_session(
            app_id=app_id, user_id=user.id, refresh_token_hash="",
            user_agent=user_agent, ip_address=ip_address,
            expires_in=self._settings.session_expiry,
        )
        # Create refresh token (JWT presented to client) and hash it for storage
        refresh_token = self._tokens.encode_refresh_token(
            self._tokens.create_refresh_token_payload(subject=user.id, app_id=app_id, session_id=session.id)
        )
        refresh_hash = self._tokens.hash_token(refresh_token)
        self._refresh_tokens.create_refresh_token(
            app_id=app_id, session_id=session.id, token_hash=refresh_hash,
            expires_in=self._settings.refresh_token_expiry,
        )

        access_token = self._tokens.create_access_token(subject=user.id, app_id=app_id)

        self._sessions.update_session_activity(app_id, session.id)
        self._audit.store_event(app_id=app_id, user_id=user.id, event_type="login.success",
                                description="User logged in", ip_address=ip_address)

        return {
            "user": self._user_summary(user),
            "tokens": {
                "access_token": access_token,
                "refresh_token": refresh_token,
                "access_token_expires_in": self._settings.access_token_expiry,
            },
            "session_id": session.id,
            "email_verification_required": not user.is_verified,
        }

    # ------------------------------------------------------------------ #
    # Logout / refresh
    # ------------------------------------------------------------------ #
    def logout(self, app_id: str, session_id: str, ip_address: Optional[str] = None) -> bool:
        revoked = self._sessions.revoke_session(app_id, session_id)
        if revoked:
            self._audit.store_event(app_id=app_id, user_id=None, event_type="session.revoked",
                                    description="Session revoked (logout)", ip_address=ip_address)
        return revoked

    def refresh(self, app_id: str, refresh_token: str, ip_address: Optional[str] = None) -> dict:
        payload = self._tokens.decode_token(refresh_token)
        if payload.get("typ") != "refresh":
            raise UnauthorizedError("Invalid token type")

        user_id = payload["sub"]
        session_id = payload.get("session_id")
        if not session_id:
            raise UnauthorizedError("Invalid refresh token")

        # Lookup session by refresh token hash is not possible from plaintext;
        # instead we locate the session by id and verify the stored hash against
        # a rotated token. Since we only have the plaintext refresh token here,
        # verify it against the session's stored hash.
        session = self._sessions.get_session(app_id, session_id)
        if not session or session.is_revoked:
            raise UnauthorizedError("Session revoked or not found")

        if not self._tokens.verify_token(refresh_token, session.refresh_token_hash or ""):
            # Reuse detection: revoke all sessions for the user (possible theft)
            self._sessions.revoke_all_sessions_for_user(app_id, user_id)
            self._audit.store_event(app_id=app_id, user_id=user_id, event_type="refresh.reuse_detected",
                                    description="Refresh token reuse detected; all sessions revoked", ip_address=ip_address)
            raise UnauthorizedError("Invalid or revoked refresh token")

        # Rotate: create new refresh token, revoke old session
        self._sessions.revoke_session(app_id, session_id)
        new_session = self._sessions.create_session(
            app_id=app_id, user_id=user_id, refresh_token_hash="",
            ip_address=ip_address, expires_in=self._settings.session_expiry,
        )
        new_refresh_token = self._tokens.encode_refresh_token(
            self._tokens.create_refresh_token_payload(subject=user_id, app_id=app_id, session_id=new_session.id)
        )
        new_refresh_hash = self._tokens.hash_token(new_refresh_token)
        self._refresh_tokens.create_refresh_token(
            app_id=app_id, session_id=new_session.id, token_hash=new_refresh_hash,
            expires_in=self._settings.refresh_token_expiry,
        )

        access_token = self._tokens.create_access_token(subject=user_id, app_id=app_id)

        self._sessions.update_session_activity(app_id, new_session.id)
        self._audit.store_event(app_id=app_id, user_id=user_id, event_type="refresh.success",
                                description="Access token refreshed (rotation)", ip_address=ip_address)

        user = self._users.get_user_by_id(app_id, user_id)
        return {
            "user": self._user_summary(user) if user else None,
            "tokens": {
                "access_token": access_token,
                "refresh_token": new_refresh_token,
                "access_token_expires_in": self._settings.access_token_expiry,
            },
            "session_id": new_session.id,
        }

    # ------------------------------------------------------------------ #
    # Profile
    # ------------------------------------------------------------------ #
    def get_user(self, app_id: str, user_id: str) -> dict:
        user = self._users.get_user_by_id(app_id, user_id)
        if not user:
            raise NotFoundError("User not found")
        return self._user_summary(user)

    def verify_password(self, app_id: str, user_id: str, password: str) -> bool:
        user = self._users.get_user_by_id(app_id, user_id)
        if not user or not user.password_hash:
            return False
        return self._password.verify(password, user.password_hash)

    def update_user(self, app_id: str, user_id: str, fields: dict, ip_address: Optional[str] = None) -> dict:
        allowed = {"email", "password"}
        update_fields = {k: v for k, v in fields.items() if k in allowed}
        if "password" in update_fields:
            update_fields["password_hash"] = self._password.hash(update_fields.pop("password"))
        user = self._users.update_user(app_id, user_id, update_fields)
        if not user:
            raise NotFoundError("User not found")
        self._audit.store_event(app_id=app_id, user_id=user_id, event_type="user.updated",
                                description="User profile updated", ip_address=ip_address)
        return self._user_summary(user)

    def delete_user(self, app_id: str, user_id: str, ip_address: Optional[str] = None) -> bool:
        user = self._users.get_user_by_id(app_id, user_id)
        if not user:
            raise NotFoundError("User not found")
        # Audit before deletion so the event still references the user.
        self._audit.store_event(app_id=app_id, user_id=user_id, event_type="user.deleted",
                                description="User account deleted", ip_address=ip_address)
        result = self._users.delete_user(app_id, user_id)
        return result

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    def _user_summary(self, user) -> dict:
        return {
            "id": user.id,
            "email": user.email,
            "is_verified": user.is_verified,
            "is_active": user.is_active,
            "created_at": user.created_at.isoformat() if user.created_at else None,
        }


def build_auth_service(settings: Settings, provider) -> AuthenticationService:
    """Wire up an AuthenticationService from a composite provider."""
    return AuthenticationService(
        settings=settings,
        user_provider=provider,
        session_provider=provider,
        refresh_provider=provider,
        audit_provider=provider,
        password_service=get_password_service(),
        token_service=get_token_service(settings),
    )


def get_password_service() -> PasswordService:
    from app.core.security import get_password_service as _g
    return _g()


def get_token_service(settings: Settings) -> TokenService:
    from app.core.security import get_token_service as _g
    return _g(settings)
