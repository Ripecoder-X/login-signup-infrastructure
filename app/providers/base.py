"""Abstract base interfaces for database / auth providers.

The authentication core depends ONLY on these interfaces. Concrete providers
(PostgreSQL, Firebase) implement them. If a provider cannot support an
operation it raises NotSupportedError with a clear message.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from app.core.exceptions import NotSupportedError


@dataclass
class UserRecord:
    id: str
    app_id: str
    email: str
    password_hash: Optional[str]
    is_verified: bool = False
    is_active: bool = True
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SessionRecord:
    id: str
    app_id: str
    user_id: str
    refresh_token_hash: Optional[str]
    user_agent: Optional[str] = None
    ip_address: Optional[str] = None
    is_revoked: bool = False
    created_at: Optional[datetime] = None
    last_activity: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ApplicationRecord:
    id: str
    name: str
    client_id: str
    client_secret_hash: str
    allowed_origins: List[str] = field(default_factory=list)
    is_active: bool = True
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RoleRecord:
    id: str
    app_id: str
    name: str
    description: Optional[str] = None
    created_at: Optional[datetime] = None


@dataclass
class PermissionRecord:
    id: str
    app_id: str
    name: str
    resource: Optional[str] = None
    action: Optional[str] = None
    description: Optional[str] = None
    created_at: Optional[datetime] = None


@dataclass
class AuditEventRecord:
    id: str
    app_id: str
    user_id: Optional[str]
    event_type: str
    description: Optional[str]
    ip_address: Optional[str]
    created_at: Optional[datetime] = None


@dataclass
class TokenPair:
    access_token: str
    refresh_token: str
    access_token_expires_in: int


class UserProvider(ABC):
    @abstractmethod
    def create_user(self, app_id: str, email: str, password_hash: str) -> UserRecord: ...
    @abstractmethod
    def get_user_by_id(self, app_id: str, user_id: str) -> Optional[UserRecord]: ...
    @abstractmethod
    def get_user_by_email(self, app_id: str, email: str) -> Optional[UserRecord]: ...
    @abstractmethod
    def update_user(self, app_id: str, user_id: str, fields: Dict[str, Any]) -> Optional[UserRecord]: ...
    @abstractmethod
    def delete_user(self, app_id: str, user_id: str) -> bool: ...
    @abstractmethod
    def list_users(self, app_id: str, limit: int = 50, offset: int = 0) -> List[UserRecord]: ...


class SessionProvider(ABC):
    @abstractmethod
    def create_session(self, app_id: str, user_id: str, refresh_token_hash: str,
                       user_agent: Optional[str] = None, ip_address: Optional[str] = None,
                       expires_in: Optional[int] = None) -> SessionRecord: ...
    @abstractmethod
    def get_session(self, app_id: str, session_id: str) -> Optional[SessionRecord]: ...
    @abstractmethod
    def get_session_by_refresh_token_hash(self, app_id: str, refresh_token_hash: str) -> Optional[SessionRecord]: ...
    @abstractmethod
    def update_session_activity(self, app_id: str, session_id: str) -> None: ...
    @abstractmethod
    def revoke_session(self, app_id: str, session_id: str) -> bool: ...
    @abstractmethod
    def revoke_all_sessions_for_user(self, app_id: str, user_id: str) -> int: ...
    @abstractmethod
    def list_user_sessions(self, app_id: str, user_id: str) -> List[SessionRecord]: ...
    @abstractmethod
    def cleanup_expired_sessions(self) -> int: ...


class RefreshTokenProvider(ABC):
    """Refresh tokens are stored separately to enable rotation & reuse detection."""

    @abstractmethod
    def create_refresh_token(self, app_id: str, session_id: str, token_hash: str,
                             expires_in: Optional[int] = None) -> str: ...
    @abstractmethod
    def get_refresh_token(self, app_id: str, token_id: str) -> Optional[Dict[str, Any]]: ...
    @abstractmethod
    def revoke_refresh_token(self, app_id: str, token_id: str) -> bool: ...
    @abstractmethod
    def revoke_refresh_tokens_for_session(self, app_id: str, session_id: str) -> int: ...


class RBACProvider(ABC):
    @abstractmethod
    def create_role(self, app_id: str, name: str, description: Optional[str] = None) -> RoleRecord: ...
    @abstractmethod
    def get_role(self, app_id: str, role_id: str) -> Optional[RoleRecord]: ...
    @abstractmethod
    def get_role_by_name(self, app_id: str, name: str) -> Optional[RoleRecord]: ...
    @abstractmethod
    def list_roles(self, app_id: str) -> List[RoleRecord]: ...
    @abstractmethod
    def assign_role(self, app_id: str, user_id: str, role_id: str) -> bool: ...
    @abstractmethod
    def remove_role(self, app_id: str, user_id: str, role_id: str) -> bool: ...
    @abstractmethod
    def get_user_roles(self, app_id: str, user_id: str) -> List[RoleRecord]: ...
    @abstractmethod
    def create_permission(self, app_id: str, name: str, resource: Optional[str] = None,
                          action: Optional[str] = None, description: Optional[str] = None) -> PermissionRecord: ...
    @abstractmethod
    def get_permission(self, app_id: str, permission_id: str) -> Optional[PermissionRecord]: ...
    @abstractmethod
    def list_permissions(self, app_id: str) -> List[PermissionRecord]: ...
    @abstractmethod
    def grant_permission_to_role(self, app_id: str, role_id: str, permission_id: str) -> bool: ...
    @abstractmethod
    def user_has_permission(self, app_id: str, user_id: str, permission_name: str) -> bool: ...
    @abstractmethod
    def user_permissions(self, app_id: str, user_id: str) -> List[str]: ...


class AuditProvider(ABC):
    @abstractmethod
    def store_event(self, app_id: str, user_id: Optional[str], event_type: str,
                    description: Optional[str], ip_address: Optional[str]) -> AuditEventRecord: ...
    @abstractmethod
    def list_events(self, app_id: str, user_id: Optional[str] = None,
                    limit: int = 50, offset: int = 0) -> List[AuditEventRecord]: ...


class CredentialTokenProvider(ABC):
    """Single-use, expiring tokens for email verification and password reset."""

    @abstractmethod
    def create_email_verification_token(self, app_id: str, user_id: str) -> str: ...

    @abstractmethod
    def verify_email_token(self, app_id: str, token: str) -> Optional[str]:  # returns user_id
        ...

    @abstractmethod
    def resend_email_verification(self, app_id: str, user_id: str) -> str: ...

    @abstractmethod
    def create_password_reset_token(self, app_id: str, user_id: str) -> str: ...

    @abstractmethod
    def verify_password_reset_token(self, app_id: str, token: str) -> Optional[str]:  # returns user_id
        ...

    @abstractmethod
    def consume_password_reset_token(self, app_id: str, token: str) -> bool: ...

    @abstractmethod
    def reset_password(self, app_id: str, user_id: str, new_password_hash: str) -> bool: ...


class ApplicationProvider(ABC):
    @abstractmethod
    def create_application(self, name: str, client_id: str, client_secret_hash: str,
                           allowed_origins: Optional[List[str]] = None) -> ApplicationRecord: ...
    @abstractmethod
    def get_application(self, app_id: str) -> Optional[ApplicationRecord]: ...
    @abstractmethod
    def get_application_by_client_id(self, client_id: str) -> Optional[ApplicationRecord]: ...
    @abstractmethod
    def list_applications(self, limit: int = 50, offset: int = 0) -> List[ApplicationRecord]: ...
    @abstractmethod
    def rotate_client_secret(self, app_id: str) -> str: ...
    @abstractmethod
    def deactivate_application(self, app_id: str) -> bool: ...
    @abstractmethod
    def verify_client_secret(self, app_id: str, client_secret: str) -> bool: ...
