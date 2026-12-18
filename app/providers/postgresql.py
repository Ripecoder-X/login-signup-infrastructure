"""PostgreSQL provider implementation using SQLAlchemy 2.0.

Implements every provider interface. All operations are parameterized via
SQLAlchemy ORM (no raw string interpolation), preventing SQL injection.
"""

import json
import secrets
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select, func, delete
from sqlalchemy.orm import Session, joinedload

from app.core.security import get_token_service
from app.core.exceptions import NotFoundError
from app.extensions.db import get_session
from app.models import (
    Application,
    AuditEvent,
    EmailVerificationToken,
    OtpToken,
    PasswordResetToken,
    Permission,
    Role,
    RolePermission,
    Session,
    User,
    UserRole,
)
from app.providers.base import (
    ApplicationProvider,
    AuditEventRecord,
    AuditProvider,
    ApplicationRecord,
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


class PostgreSQLProvider(UserProvider, SessionProvider, RefreshTokenProvider, RBACProvider, AuditProvider, ApplicationProvider, CredentialTokenProvider):
    """PostgreSQL-backed implementation of all provider interfaces."""

    def __init__(self, database_url: str, settings=None):
        from app.extensions.db import init_db
        self._session_factory = init_db(database_url)
        self._settings = settings
        self._token_service = get_token_service(settings) if settings else None

    # ------------------------------------------------------------------ #
    # Session helper (commits on success, rolls back on error)
    # ------------------------------------------------------------------ #
    @contextmanager
    def _session(self):
        session = self._session_factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    # ------------------------------------------------------------------ #
    # Users
    # ------------------------------------------------------------------ #
    def create_user(self, app_id: str, email: str, password_hash: str) -> UserRecord:
        with self._session() as s:
            existing = s.execute(select(User).where(User.app_id == app_id, User.email == email)).scalar_one_or_none()
            if existing:
                from app.core.exceptions import ConflictError
                raise ConflictError("Email already registered for this application")
            user = User(app_id=app_id, email=email, password_hash=password_hash)
            s.add(user)
            s.flush()
            s.refresh(user)
            return self._user_to_record(user)

    def get_user_by_id(self, app_id: str, user_id: str) -> Optional[UserRecord]:
        with self._session() as s:
            user = s.execute(select(User).where(User.id == user_id, User.app_id == app_id)).scalar_one_or_none()
            return self._user_to_record(user) if user else None

    def get_user_by_email(self, app_id: str, email: str) -> Optional[UserRecord]:
        with self._session() as s:
            user = s.execute(select(User).where(User.app_id == app_id, User.email == email)).scalar_one_or_none()
            return self._user_to_record(user) if user else None

    def update_user(self, app_id: str, user_id: str, fields: Dict[str, Any]) -> Optional[UserRecord]:
        with self._session() as s:
            user = s.execute(select(User).where(User.id == user_id, User.app_id == app_id)).scalar_one_or_none()
            if not user:
                return None
            for key, value in fields.items():
                if hasattr(user, key):
                    setattr(user, key, value)
            s.flush()
            s.refresh(user)
            return self._user_to_record(user)

    def delete_user(self, app_id: str, user_id: str) -> bool:
        with self._session() as s:
            user = s.execute(select(User).where(User.id == user_id, User.app_id == app_id)).scalar_one_or_none()
            if not user:
                return False
            s.delete(user)
            s.flush()
            return True

    def list_users(self, app_id: str, limit: int = 50, offset: int = 0) -> List[UserRecord]:
        with self._session() as s:
            rows = s.execute(select(User).where(User.app_id == app_id).offset(offset).limit(limit)).scalars().all()
            return [self._user_to_record(u) for u in rows]

    @staticmethod
    def _user_to_record(u: User) -> UserRecord:
        return UserRecord(
            id=u.id, app_id=u.app_id, email=u.email, password_hash=u.password_hash,
            is_verified=u.is_verified, is_active=u.is_active,
            created_at=u.created_at, updated_at=u.updated_at,
        )

    # ------------------------------------------------------------------ #
    # Sessions
    # ------------------------------------------------------------------ #
    def create_session(self, app_id: str, user_id: str, refresh_token_hash: str,
                       user_agent: Optional[str] = None, ip_address: Optional[str] = None,
                       expires_in: Optional[int] = None) -> SessionRecord:
        with self._session() as s:
            expires_at = None
            if expires_in:
                expires_at = datetime.now(timezone.utc) + timedelta(seconds=expires_in)
            session = Session(
                app_id=app_id, user_id=user_id, refresh_token_hash=refresh_token_hash,
                user_agent=user_agent, ip_address=ip_address, expires_at=expires_at,
            )
            s.add(session)
            s.flush()
            s.refresh(session)
            return self._session_to_record(session)

    def get_session(self, app_id: str, session_id: str) -> Optional[SessionRecord]:
        with self._session() as s:
            session = s.execute(select(Session).where(Session.id == session_id, Session.app_id == app_id)).scalar_one_or_none()
            return self._session_to_record(session) if session else None

    def get_session_by_refresh_token_hash(self, app_id: str, refresh_token_hash: str) -> Optional[SessionRecord]:
        with self._session() as s:
            session = s.execute(select(Session).where(Session.app_id == app_id, Session.refresh_token_hash == refresh_token_hash)).scalar_one_or_none()
            return self._session_to_record(session) if session else None

    def update_session_activity(self, app_id: str, session_id: str) -> None:
        with self._session() as s:
            session = s.execute(select(Session).where(Session.id == session_id, Session.app_id == app_id)).scalar_one_or_none()
            if session:
                session.last_activity = datetime.now(timezone.utc)
                s.flush()

    def revoke_session(self, app_id: str, session_id: str) -> bool:
        with self._session() as s:
            session = s.execute(select(Session).where(Session.id == session_id, Session.app_id == app_id)).scalar_one_or_none()
            if not session:
                return False
            session.is_revoked = True
            s.flush()
            return True

    def revoke_all_sessions_for_user(self, app_id: str, user_id: str) -> int:
        with self._session() as s:
            rows = s.execute(select(Session).where(Session.app_id == app_id, Session.user_id == user_id, Session.is_revoked == False)).scalars().all()  # noqa: E712
            for row in rows:
                row.is_revoked = True
            s.flush()
            return len(rows)

    def list_user_sessions(self, app_id: str, user_id: str) -> List[SessionRecord]:
        with self._session() as s:
            rows = s.execute(select(Session).where(Session.app_id == app_id, Session.user_id == user_id)).scalars().all()
            return [self._session_to_record(r) for r in rows]

    def cleanup_expired_sessions(self) -> int:
        with self._session() as s:
            now = datetime.now(timezone.utc)
            rows = s.execute(select(Session).where(Session.expires_at != None, Session.expires_at < now)).scalars().all()  # noqa: E711
            count = len(rows)
            for row in rows:
                s.delete(row)
            s.flush()
            return count

    @staticmethod
    def _session_to_record(s: Session) -> SessionRecord:
        return SessionRecord(
            id=s.id, app_id=s.app_id, user_id=s.user_id, refresh_token_hash=s.refresh_token_hash,
            user_agent=s.user_agent, ip_address=s.ip_address, is_revoked=s.is_revoked,
            created_at=s.created_at, last_activity=s.last_activity, expires_at=s.expires_at,
        )

    # ------------------------------------------------------------------ #
    # Refresh tokens (separate table for rotation & reuse detection)
    # ------------------------------------------------------------------ #
    def create_refresh_token(self, app_id: str, session_id: str, token_hash: str,
                             expires_in: Optional[int] = None) -> str:
        # For PostgreSQL, refresh token is stored on the session row; the
        # session id doubles as the token id for rotation tracking.
        with self._session() as s:
            session = s.execute(select(Session).where(Session.id == session_id, Session.app_id == app_id)).scalar_one_or_none()
            if not session:
                raise NotFoundError("Session not found")
            session.refresh_token_hash = token_hash
            if expires_in:
                session.expires_at = datetime.now(timezone.utc) + timedelta(seconds=expires_in)
            s.flush()
            return session.id

    def get_refresh_token(self, app_id: str, token_id: str) -> Optional[Dict[str, Any]]:
        with self._session() as s:
            session = s.execute(select(Session).where(Session.id == token_id, Session.app_id == app_id)).scalar_one_or_none()
            if not session:
                return None
            return {"session_id": session.id, "user_id": session.user_id, "token_hash": session.refresh_token_hash,
                    "expires_at": session.expires_at, "is_revoked": session.is_revoked}

    def revoke_refresh_token(self, app_id: str, token_id: str) -> bool:
        return self.revoke_session(app_id, token_id)

    def revoke_refresh_tokens_for_session(self, app_id: str, session_id: str) -> int:
        return 1 if self.revoke_session(app_id, session_id) else 0

    # ------------------------------------------------------------------ #
    # RBAC
    # ------------------------------------------------------------------ #
    def create_role(self, app_id: str, name: str, description: Optional[str] = None) -> RoleRecord:
        with self._session() as s:
            existing = s.execute(select(Role).where(Role.app_id == app_id, Role.name == name)).scalar_one_or_none()
            if existing:
                from app.core.exceptions import ConflictError
                raise ConflictError("Role already exists")
            role = Role(app_id=app_id, name=name, description=description)
            s.add(role)
            s.flush()
            s.refresh(role)
            return self._role_to_record(role)

    def get_role(self, app_id: str, role_id: str) -> Optional[RoleRecord]:
        with self._session() as s:
            role = s.execute(select(Role).where(Role.id == role_id, Role.app_id == app_id)).scalar_one_or_none()
            return self._role_to_record(role) if role else None

    def get_role_by_name(self, app_id: str, name: str) -> Optional[RoleRecord]:
        with self._session() as s:
            role = s.execute(select(Role).where(Role.app_id == app_id, Role.name == name)).scalar_one_or_none()
            return self._role_to_record(role) if role else None

    def list_roles(self, app_id: str) -> List[RoleRecord]:
        with self._session() as s:
            rows = s.execute(select(Role).where(Role.app_id == app_id)).scalars().all()
            return [self._role_to_record(r) for r in rows]

    def assign_role(self, app_id: str, user_id: str, role_id: str) -> bool:
        with self._session() as s:
            # verify role belongs to app
            role = s.execute(select(Role).where(Role.id == role_id, Role.app_id == app_id)).scalar_one_or_none()
            if not role:
                return False
            exists = s.execute(select(UserRole).where(UserRole.user_id == user_id, UserRole.role_id == role_id)).scalar_one_or_none()
            if exists:
                return True
            s.add(UserRole(user_id=user_id, role_id=role_id))
            s.flush()
            return True

    def remove_role(self, app_id: str, user_id: str, role_id: str) -> bool:
        with self._session() as s:
            row = s.execute(select(UserRole).where(UserRole.user_id == user_id, UserRole.role_id == role_id)).scalar_one_or_none()
            if not row:
                return False
            s.delete(row)
            s.flush()
            return True

    def get_user_roles(self, app_id: str, user_id: str) -> List[RoleRecord]:
        with self._session() as s:
            rows = s.execute(select(Role).join(UserRole, Role.id == UserRole.role_id).where(UserRole.user_id == user_id, Role.app_id == app_id)).scalars().all()
            return [self._role_to_record(r) for r in rows]

    def create_permission(self, app_id: str, name: str, resource: Optional[str] = None,
                          action: Optional[str] = None, description: Optional[str] = None) -> PermissionRecord:
        with self._session() as s:
            existing = s.execute(select(Permission).where(Permission.app_id == app_id, Permission.name == name)).scalar_one_or_none()
            if existing:
                from app.core.exceptions import ConflictError
                raise ConflictError("Permission already exists")
            perm = Permission(app_id=app_id, name=name, resource=resource, action=action, description=description)
            s.add(perm)
            s.flush()
            s.refresh(perm)
            return self._permission_to_record(perm)

    def get_permission(self, app_id: str, permission_id: str) -> Optional[PermissionRecord]:
        with self._session() as s:
            perm = s.execute(select(Permission).where(Permission.id == permission_id, Permission.app_id == app_id)).scalar_one_or_none()
            return self._permission_to_record(perm) if perm else None

    def list_permissions(self, app_id: str) -> List[PermissionRecord]:
        with self._session() as s:
            rows = s.execute(select(Permission).where(Permission.app_id == app_id)).scalars().all()
            return [self._permission_to_record(r) for r in rows]

    def grant_permission_to_role(self, app_id: str, role_id: str, permission_id: str) -> bool:
        with self._session() as s:
            role = s.execute(select(Role).where(Role.id == role_id, Role.app_id == app_id)).scalar_one_or_none()
            perm = s.execute(select(Permission).where(Permission.id == permission_id, Permission.app_id == app_id)).scalar_one_or_none()
            if not role or not perm:
                return False
            exists = s.execute(select(RolePermission).where(RolePermission.role_id == role_id, RolePermission.permission_id == permission_id)).scalar_one_or_none()
            if exists:
                return True
            s.add(RolePermission(role_id=role_id, permission_id=permission_id))
            s.flush()
            return True

    def user_has_permission(self, app_id: str, user_id: str, permission_name: str) -> bool:
        with self._session() as s:
            row = s.execute(
                select(Permission.id)
                .join(RolePermission, RolePermission.permission_id == Permission.id)
                .join(Role, Role.id == RolePermission.role_id)
                .join(UserRole, UserRole.role_id == Role.id)
                .where(UserRole.user_id == user_id, Role.app_id == app_id, Permission.app_id == app_id, Permission.name == permission_name)
            ).scalar_one_or_none()
            return row is not None

    def user_permissions(self, app_id: str, user_id: str) -> List[str]:
        with self._session() as s:
            rows = s.execute(
                select(Permission.name)
                .join(RolePermission, RolePermission.permission_id == Permission.id)
                .join(Role, Role.id == RolePermission.role_id)
                .join(UserRole, UserRole.role_id == Role.id)
                .where(UserRole.user_id == user_id, Role.app_id == app_id, Permission.app_id == app_id)
            ).scalars().all()
            return list(rows)

    @staticmethod
    def _role_to_record(r: Role) -> RoleRecord:
        return RoleRecord(id=r.id, app_id=r.app_id, name=r.name, description=r.description, created_at=r.created_at)

    @staticmethod
    def _permission_to_record(p: Permission) -> PermissionRecord:
        return PermissionRecord(id=p.id, app_id=p.app_id, name=p.name, resource=p.resource,
                                action=p.action, description=p.description, created_at=p.created_at)

    # ------------------------------------------------------------------ #
    # Credential tokens (email verification / password reset)
    # ------------------------------------------------------------------ #
    def create_email_verification_token(self, app_id: str, user_id: str) -> str:
        user = self.get_user_by_id(app_id, user_id)
        if not user:
            raise NotFoundError("User not found")
        plain = self._token_service.generate_secure_token()
        token_hash = self._token_service.hash_token(plain)
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=self._settings.email_verification_expiry)
        with self._session() as s:
            # Invalidate any existing unused verification tokens for this user
            s.execute(delete(EmailVerificationToken).where(
                EmailVerificationToken.user_id == user_id,
                EmailVerificationToken.used_at.is_(None),
            ))
            record = EmailVerificationToken(user_id=user_id, token_hash=token_hash, expires_at=expires_at)
            s.add(record)
            s.flush()
        return plain

    def verify_email_token(self, app_id: str, token: str) -> Optional[str]:
        with self._session() as s:
            record = s.execute(
                select(EmailVerificationToken)
                .join(User, User.id == EmailVerificationToken.user_id)
                .where(User.app_id == app_id, EmailVerificationToken.used_at.is_(None))
            ).scalars().all()
            for cand in record:
                if self._token_service.verify_token(token, cand.token_hash):
                    if cand.expires_at and cand.expires_at < datetime.now(timezone.utc):
                        continue
                    cand.used_at = datetime.now(timezone.utc)
                    s.flush()
                    # mark user verified
                    u = s.execute(select(User).where(User.id == cand.user_id)).scalar_one()
                    u.is_verified = True
                    s.flush()
                    return cand.user_id
            return None

    def resend_email_verification(self, app_id: str, user_id: str) -> str:
        return self.create_email_verification_token(app_id, user_id)

    def create_password_reset_token(self, app_id: str, user_id: str) -> str:
        user = self.get_user_by_id(app_id, user_id)
        if not user:
            raise NotFoundError("User not found")
        plain = self._token_service.generate_secure_token()
        token_hash = self._token_service.hash_token(plain)
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=self._settings.password_reset_expiry)
        with self._session() as s:
            s.execute(delete(PasswordResetToken).where(
                PasswordResetToken.user_id == user_id,
                PasswordResetToken.used_at.is_(None),
            ))
            record = PasswordResetToken(user_id=user_id, token_hash=token_hash, expires_at=expires_at)
            s.add(record)
            s.flush()
        return plain

    def verify_password_reset_token(self, app_id: str, token: str) -> Optional[str]:
        with self._session() as s:
            record = s.execute(
                select(PasswordResetToken)
                .join(User, User.id == PasswordResetToken.user_id)
                .where(User.app_id == app_id, PasswordResetToken.used_at.is_(None))
            ).scalars().all()
            for cand in record:
                if self._token_service.verify_token(token, cand.token_hash):
                    if cand.expires_at and cand.expires_at < datetime.now(timezone.utc):
                        continue
                    return cand.user_id
            return None

    def consume_password_reset_token(self, app_id: str, token: str) -> bool:
        with self._session() as s:
            record = s.execute(
                select(PasswordResetToken)
                .join(User, User.id == PasswordResetToken.user_id)
                .where(User.app_id == app_id, PasswordResetToken.used_at.is_(None))
            ).scalars().all()
            for cand in record:
                if self._token_service.verify_token(token, cand.token_hash):
                    cand.used_at = datetime.now(timezone.utc)
                    s.flush()
                    return True
            return False

    def reset_password(self, app_id: str, user_id: str, new_password_hash: str) -> bool:
        user = self.update_user(app_id, user_id, {"password_hash": new_password_hash})
        return user is not None

    # ------------------------------------------------------------------ #
    # OTP (login two-factor)
    # ------------------------------------------------------------------ #
    def create_otp_token(self, app_id: str, user_id: str) -> str:
        """Generate a 6-digit OTP, hash it, store it, return the plain code."""
        user = self.get_user_by_id(app_id, user_id)
        if not user:
            raise NotFoundError("User not found")
        plain = f"{secrets.randbelow(1000000):06d}"
        token_hash = self._token_service.hash_token(plain)
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=self._settings.otp_expiry)
        with self._session() as s:
            s.execute(delete(OtpToken).where(
                OtpToken.user_id == user_id,
                OtpToken.used_at.is_(None),
            ))
            record = OtpToken(user_id=user_id, token_hash=token_hash, expires_at=expires_at)
            s.add(record)
            s.flush()
        return plain

    def verify_otp_token(self, app_id: str, token: str) -> Optional[str]:
        """Verify a 6-digit OTP code. Returns user_id if valid, else None."""
        with self._session() as s:
            record = s.execute(
                select(OtpToken)
                .join(User, User.id == OtpToken.user_id)
                .where(User.app_id == app_id, OtpToken.used_at.is_(None))
            ).scalars().all()
            for cand in record:
                if self._token_service.verify_token(token, cand.token_hash):
                    if cand.expires_at and cand.expires_at < datetime.now(timezone.utc):
                        continue
                    cand.used_at = datetime.now(timezone.utc)
                    s.flush()
                    return cand.user_id
            return None

    # ------------------------------------------------------------------ #
    # Audit
    # ------------------------------------------------------------------ #
    def store_event(self, app_id: str, user_id: Optional[str], event_type: str,
                    description: Optional[str], ip_address: Optional[str]) -> AuditEventRecord:
        with self._session() as s:
            event = AuditEvent(app_id=app_id, user_id=user_id, event_type=event_type,
                               description=description, ip_address=ip_address)
            s.add(event)
            s.flush()
            s.refresh(event)
            return self._audit_to_record(event)

    def list_events(self, app_id: str, user_id: Optional[str] = None,
                    limit: int = 50, offset: int = 0) -> List[AuditEventRecord]:
        with self._session() as s:
            query = select(AuditEvent).where(AuditEvent.app_id == app_id)
            if user_id:
                query = query.where(AuditEvent.user_id == user_id)
            query = query.order_by(AuditEvent.created_at.desc()).offset(offset).limit(limit)
            rows = s.execute(query).scalars().all()
            return [self._audit_to_record(r) for r in rows]

    @staticmethod
    def _audit_to_record(a: AuditEvent) -> AuditEventRecord:
        return AuditEventRecord(id=a.id, app_id=a.app_id, user_id=a.user_id, event_type=a.event_type,
                                description=a.description, ip_address=a.ip_address, created_at=a.created_at)

    # ------------------------------------------------------------------ #
    # Applications
    # ------------------------------------------------------------------ #
    def create_application(self, name: str, client_id: str, client_secret_hash: str,
                           allowed_origins: Optional[List[str]] = None) -> ApplicationRecord:
        with self._session() as s:
            existing = s.execute(select(Application).where(Application.client_id == client_id)).scalar_one_or_none()
            if existing:
                from app.core.exceptions import ConflictError
                raise ConflictError("Client ID already exists")
            existing_name = s.execute(select(Application).where(Application.name == name)).scalar_one_or_none()
            if existing_name:
                from app.core.exceptions import ConflictError
                raise ConflictError("Application name already exists")
            app = Application(name=name, client_id=client_id, client_secret_hash=client_secret_hash,
                              allowed_origins=json.dumps(allowed_origins or ["*"]))
            s.add(app)
            s.flush()
            s.refresh(app)
            return self._application_to_record(app)

    def get_application(self, app_id: str) -> Optional[ApplicationRecord]:
        with self._session() as s:
            app = s.execute(select(Application).where(Application.id == app_id)).scalar_one_or_none()
            return self._application_to_record(app) if app else None

    def get_application_by_client_id(self, client_id: str) -> Optional[ApplicationRecord]:
        with self._session() as s:
            app = s.execute(select(Application).where(Application.client_id == client_id)).scalar_one_or_none()
            return self._application_to_record(app) if app else None

    def list_applications(self, limit: int = 50, offset: int = 0) -> List[ApplicationRecord]:
        with self._session() as s:
            rows = s.execute(select(Application).offset(offset).limit(limit)).scalars().all()
            return [self._application_to_record(r) for r in rows]

    def rotate_client_secret(self, app_id: str) -> str:
        from app.core.security import get_token_service
        # generate a new secret
        import secrets
        new_secret = secrets.token_urlsafe(32)
        from passlib.context import CryptContext
        pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")
        secret_hash = pwd_context.hash(new_secret)
        with self._session() as s:
            app = s.execute(select(Application).where(Application.id == app_id)).scalar_one_or_none()
            if not app:
                raise NotFoundError("Application not found")
            app.client_secret_hash = secret_hash
            s.flush()
        return new_secret

    def deactivate_application(self, app_id: str) -> bool:
        with self._session() as s:
            app = s.execute(select(Application).where(Application.id == app_id)).scalar_one_or_none()
            if not app:
                return False
            app.is_active = False
            s.flush()
            return True

    def verify_client_secret(self, app_id: str, client_secret: str) -> bool:
        from passlib.context import CryptContext
        pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")
        with self._session() as s:
            app = s.execute(select(Application).where(Application.id == app_id)).scalar_one_or_none()
            if not app or not app.client_secret_hash:
                return False
            return pwd_context.verify(client_secret, app.client_secret_hash)

    @staticmethod
    def _application_to_record(a: Application) -> ApplicationRecord:
        return ApplicationRecord(
            id=a.id, name=a.name, client_id=a.client_id,
            client_secret_hash=a.client_secret_hash, allowed_origins=a.origins_list,
            is_active=a.is_active, created_at=a.created_at, updated_at=a.updated_at,
        )
