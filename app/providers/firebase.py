"""Firebase Authentication provider adapter.

Firebase Auth is an identity provider (not a relational store). This adapter
implements user management natively via the Firebase Admin SDK and raises
NotSupportedError - with a clear message - for operations Firebase Auth does
not provide server-side (sessions, RBAC, audit storage, application
multi-tenancy).

Developers using Firebase should treat access tokens as Firebase ID tokens
verified with firebase_admin.auth.verify_id_token, and rely on client-side
Firebase sessions. Custom claims can be used for simple role-based
authorization.
"""

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import firebase_admin
from firebase_admin import auth as firebase_auth, credentials

from app.core.config import Settings
from app.core.exceptions import ConfigurationError
from app.providers.base import (
    ApplicationProvider,
    ApplicationRecord,
    AuditEventRecord,
    AuditProvider,
    CredentialTokenProvider,
    NotSupportedError,
    PermissionRecord,
    RBACProvider,
    RefreshTokenProvider,
    RoleRecord,
    SessionProvider,
    SessionRecord,
    TokenPair,
    UserProvider,
    UserRecord,
)

_app_initialized = False


def _ensure_initialized(settings: Settings) -> None:
    global _app_initialized
    if _app_initialized:
        return
    if not firebase_admin._apps:
        cred_path = settings.firebase_credentials_path
        if cred_path:
            cred = credentials.Certificate(cred_path)
            kwargs = {}
            if settings.firebase_project_id:
                kwargs["projectId"] = settings.firebase_project_id
            firebase_admin.initialize_app(cred, kwargs)
        else:
            # Fall back to application-default credentials
            firebase_admin.initialize_app()
    _app_initialized = True


class FirebaseUserProvider(UserProvider):
    def __init__(self, settings: Settings):
        self._settings = settings
        _ensure_initialized(settings)

    def create_user(self, app_id: str, email: str, password_hash: str) -> UserRecord:
        # Firebase manages password hashing internally; the caller should pass
        # a plaintext password, not a pre-hashed value. We accept password_hash
        # param for interface compatibility but treat it as plaintext here.
        try:
            user = firebase_auth.create_user(email=email, password=password_hash, email_verified=False)
            return UserRecord(
                id=user.uid, app_id=app_id, email=user.email or email,
                password_hash=None, is_verified=bool(user.email_verified),
                created_at=self._parse(user.user_metadata.creation_timestamp),
                updated_at=self._parse(user.user_metadata.last_updated_timestamp),
            )
        except Exception as exc:  # pragma: no cover - firebase-specific
            raise ConfigurationError(f"Firebase create_user failed: {exc}") from exc

    def get_user_by_id(self, app_id: str, user_id: str) -> Optional[UserRecord]:
        try:
            user = firebase_auth.get_user(user_id)
            return self._to_record(app_id, user)
        except firebase_auth.UserNotFoundError:
            return None
        except Exception as exc:  # pragma: no cover
            raise ConfigurationError(f"Firebase get_user_by_id failed: {exc}") from exc

    def get_user_by_email(self, app_id: str, email: str) -> Optional[UserRecord]:
        try:
            user = firebase_auth.get_user_by_email(email)
            return self._to_record(app_id, user)
        except firebase_auth.UserNotFoundError:
            return None
        except Exception as exc:  # pragma: no cover
            raise ConfigurationError(f"Firebase get_user_by_email failed: {exc}") from exc

    def update_user(self, app_id: str, user_id: str, fields: Dict[str, Any]) -> Optional[UserRecord]:
        try:
            user = firebase_auth.update_user(user_id, **fields)
            return self._to_record(app_id, user)
        except firebase_auth.UserNotFoundError:
            return None
        except Exception as exc:  # pragma: no cover
            raise ConfigurationError(f"Firebase update_user failed: {exc}") from exc

    def delete_user(self, app_id: str, user_id: str) -> bool:
        try:
            firebase_auth.delete_user(user_id)
            return True
        except firebase_auth.UserNotFoundError:
            return False
        except Exception as exc:  # pragma: no cover
            raise ConfigurationError(f"Firebase delete_user failed: {exc}") from exc

    def list_users(self, app_id: str, limit: int = 50, offset: int = 0) -> List[UserRecord]:
        result = []
        page = firebase_auth.list_users(max_results=limit)
        for user in page.users:
            result.append(self._to_record(app_id, user))
        return result

    @staticmethod
    def _parse(ts: Optional[str]) -> Optional[datetime]:
        if not ts:
            return None
        try:
            return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        except Exception:
            return None

    @classmethod
    def _to_record(cls, app_id: str, user) -> UserRecord:
        return UserRecord(
            id=user.uid, app_id=app_id, email=user.email or "",
            password_hash=None, is_verified=bool(user.email_verified),
            is_active=not user.disabled,
            created_at=cls._parse(user.user_metadata.creation_timestamp) if user.user_metadata else None,
            updated_at=cls._parse(user.user_metadata.last_updated_timestamp) if user.user_metadata else None,
            extra={"provider": "firebase"},
        )


class FirebaseSessionProvider(SessionProvider):
    def create_session(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth does not expose server-side sessions; use client-side sign-in sessions.")
    def get_session(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth does not expose server-side sessions.")
    def get_session_by_refresh_token_hash(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth does not expose server-side sessions.")
    def update_session_activity(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth does not expose server-side sessions.")
    def revoke_session(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth does not expose server-side sessions.")
    def revoke_all_sessions_for_user(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth does not expose server-side sessions; use Firebase console or revoke refresh tokens client-side.")
    def list_user_sessions(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth does not expose server-side sessions.")
    def cleanup_expired_sessions(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth does not expose server-side sessions.")


class FirebaseRefreshTokenProvider(RefreshTokenProvider):
    def create_refresh_token(self, *args, **kwargs):
        raise NotSupportedError("Firebase refresh tokens are managed client-side by the Firebase SDKs.")
    def get_refresh_token(self, *args, **kwargs):
        raise NotSupportedError("Firebase refresh tokens are managed client-side.")
    def revoke_refresh_token(self, *args, **kwargs):
        raise NotSupportedError("Firebase refresh token revocation is not available via Admin SDK.")
    def revoke_refresh_tokens_for_session(self, *args, **kwargs):
        raise NotSupportedError("Firebase refresh token revocation is not available via Admin SDK.")


class FirebaseRBACProvider(RBACProvider):
    def create_role(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth has no native roles; use custom claims for authorization.")
    def get_role(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth has no native roles; use custom claims for authorization.")
    def get_role_by_name(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth has no native roles; use custom claims for authorization.")
    def list_roles(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth has no native roles; use custom claims for authorization.")
    def assign_role(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth has no native roles; set custom claims via firebase_admin.auth.set_custom_user_claims.")
    def remove_role(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth has no native roles; use custom claims.")
    def get_user_roles(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth has no native roles; read custom claims from the ID token.")
    def create_permission(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth has no native permissions; use custom claims.")
    def get_permission(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth has no native permissions; use custom claims.")
    def list_permissions(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth has no native permissions; use custom claims.")
    def grant_permission_to_role(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth has no native permissions; use custom claims.")
    def user_has_permission(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth has no native permissions; inspect custom claims in the ID token.")
    def user_permissions(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth has no native permissions; inspect custom claims in the ID token.")


class FirebaseAuditProvider(AuditProvider):
    def store_event(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth has no server-side audit storage; stream audit logs via Firebase Analytics / Cloud Logging.")
    def list_events(self, *args, **kwargs):
        raise NotSupportedError("Firebase Auth has no server-side audit storage; stream audit logs via Firebase Analytics / Cloud Logging.")


class FirebaseCredentialTokenProvider(CredentialTokenProvider):
    def create_email_verification_token(self, *args, **kwargs):
        raise NotSupportedError("Firebase handles email verification client-side via sendEmailVerification.")
    def verify_email_token(self, *args, **kwargs):
        raise NotSupportedError("Firebase handles email verification client-side.")
    def resend_email_verification(self, *args, **kwargs):
        raise NotSupportedError("Firebase handles email verification client-side via sendEmailVerification.")
    def create_password_reset_token(self, *args, **kwargs):
        raise NotSupportedError("Firebase handles password reset client-side via sendPasswordResetEmail.")
    def verify_password_reset_token(self, *args, **kwargs):
        raise NotSupportedError("Firebase handles password reset client-side.")
    def consume_password_reset_token(self, *args, **kwargs):
        raise NotSupportedError("Firebase handles password reset client-side.")
    def reset_password(self, *args, **kwargs):
        raise NotSupportedError("Firebase handles password reset client-side via confirmPasswordReset.")


class FirebaseApplicationProvider(ApplicationProvider):
    def create_application(self, *args, **kwargs):
        raise NotSupportedError("Firebase projects are 1:1 with applications; multi-application isolation is not supported by Firebase Auth.")
    def get_application(self, *args, **kwargs):
        raise NotSupportedError("Firebase projects are 1:1 with applications.")
    def get_application_by_client_id(self, *args, **kwargs):
        raise NotSupportedError("Firebase projects are 1:1 with applications.")
    def list_applications(self, *args, **kwargs):
        raise NotSupportedError("Firebase projects are 1:1 with applications.")
    def rotate_client_secret(self, *args, **kwargs):
        raise NotSupportedError("Firebase projects are 1:1 with applications; no client secret rotation via Admin SDK.")
    def deactivate_application(self, *args, **kwargs):
        raise NotSupportedError("Firebase projects are 1:1 with applications; no deactivation via Admin SDK.")
    def verify_client_secret(self, *args, **kwargs):
        raise NotSupportedError("Firebase projects are 1:1 with applications; no client secret verification via Admin SDK.")


class FirebaseProvider(FirebaseUserProvider, FirebaseSessionProvider, FirebaseRefreshTokenProvider,
                       FirebaseRBACProvider, FirebaseAuditProvider, FirebaseApplicationProvider,
                       FirebaseCredentialTokenProvider):
    """Composite Firebase provider."""

    def __init__(self, settings: Settings):
        FirebaseUserProvider.__init__(self, settings)
