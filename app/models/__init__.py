"""SQLAlchemy models for the authentication infrastructure.

All tables are scoped by app_id to guarantee multi-application isolation.
"""

import uuid
from datetime import datetime
from typing import List, Optional

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Index,
)
from sqlalchemy.orm import relationship

from app.models.base import ModelBase


def _uuid() -> str:
    return str(uuid.uuid4())


class Application(ModelBase):
    __tablename__ = "applications"

    id = Column(String(36), primary_key=True, default=_uuid)
    name = Column(String(200), nullable=False, unique=True, index=True)
    client_id = Column(String(100), nullable=False, unique=True, index=True)
    client_secret_hash = Column(String(255), nullable=False)
    allowed_origins = Column(Text, nullable=True)  # JSON-encoded list
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    users = relationship("User", back_populates="application", cascade="all, delete-orphan")
    sessions = relationship("Session", back_populates="application", cascade="all, delete-orphan")
    roles = relationship("Role", back_populates="application", cascade="all, delete-orphan")
    permissions = relationship("Permission", back_populates="application", cascade="all, delete-orphan")
    audit_events = relationship("AuditEvent", back_populates="application", cascade="all, delete-orphan")

    @property
    def origins_list(self) -> List[str]:
        import json
        if not self.allowed_origins:
            return []
        try:
            return json.loads(self.allowed_origins)
        except Exception:
            return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]


class User(ModelBase):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("app_id", "email", name="uq_users_app_email"),
        Index("ix_users_app_email", "app_id", "email"),
    )

    id = Column(String(36), primary_key=True, default=_uuid)
    app_id = Column(String(36), ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True)
    email = Column(String(255), nullable=False, index=True)
    password_hash = Column(String(255), nullable=True)  # nullable for OAuth-only users
    is_verified = Column(Boolean, nullable=False, default=False)
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    application = relationship("Application", back_populates="users")
    sessions = relationship("Session", back_populates="user", cascade="all, delete-orphan")
    roles = relationship("UserRole", back_populates="user", cascade="all, delete-orphan")
    reset_tokens = relationship("PasswordResetToken", back_populates="user", cascade="all, delete-orphan")
    verification_tokens = relationship("EmailVerificationToken", back_populates="user", cascade="all, delete-orphan")
    otp_tokens = relationship("OtpToken", back_populates="user", cascade="all, delete-orphan")


class Session(ModelBase):
    __tablename__ = "sessions"
    __table_args__ = (
        Index("ix_sessions_app_user", "app_id", "user_id"),
        Index("ix_sessions_refresh_hash", "refresh_token_hash"),
    )

    id = Column(String(36), primary_key=True, default=_uuid)
    app_id = Column(String(36), ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    refresh_token_hash = Column(String(255), nullable=True)
    user_agent = Column(Text, nullable=True)
    ip_address = Column(String(64), nullable=True)
    is_revoked = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False)
    last_activity = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)

    application = relationship("Application", back_populates="sessions")
    user = relationship("User", back_populates="sessions")


class Role(ModelBase):
    __tablename__ = "roles"
    __table_args__ = (
        UniqueConstraint("app_id", "name", name="uq_roles_app_name"),
    )

    id = Column(String(36), primary_key=True, default=_uuid)
    app_id = Column(String(36), ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(100), nullable=False)
    description = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False)

    application = relationship("Application", back_populates="roles")
    user_roles = relationship("UserRole", back_populates="role", cascade="all, delete-orphan")
    role_permissions = relationship("RolePermission", back_populates="role", cascade="all, delete-orphan")


class Permission(ModelBase):
    __tablename__ = "permissions"
    __table_args__ = (
        UniqueConstraint("app_id", "name", name="uq_permissions_app_name"),
    )

    id = Column(String(36), primary_key=True, default=_uuid)
    app_id = Column(String(36), ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(100), nullable=False)
    resource = Column(String(100), nullable=True)
    action = Column(String(100), nullable=True)
    description = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False)

    application = relationship("Application", back_populates="permissions")
    role_permissions = relationship("RolePermission", back_populates="permission", cascade="all, delete-orphan")


class UserRole(ModelBase):
    __tablename__ = "user_roles"
    __table_args__ = (
        UniqueConstraint("user_id", "role_id", name="uq_user_roles"),
    )

    id = Column(String(36), primary_key=True, default=_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    role_id = Column(String(36), ForeignKey("roles.id", ondelete="CASCADE"), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False)

    user = relationship("User", back_populates="roles")
    role = relationship("Role", back_populates="user_roles")


class RolePermission(ModelBase):
    __tablename__ = "role_permissions"
    __table_args__ = (
        UniqueConstraint("role_id", "permission_id", name="uq_role_permissions"),
    )

    id = Column(String(36), primary_key=True, default=_uuid)
    role_id = Column(String(36), ForeignKey("roles.id", ondelete="CASCADE"), nullable=False, index=True)
    permission_id = Column(String(36), ForeignKey("permissions.id", ondelete="CASCADE"), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False)

    role = relationship("Role", back_populates="role_permissions")
    permission = relationship("Permission", back_populates="role_permissions")


class AuditEvent(ModelBase):
    __tablename__ = "audit_events"
    __table_args__ = (
        Index("ix_audit_app_created", "app_id", "created_at"),
        Index("ix_audit_app_user", "app_id", "user_id"),
    )

    id = Column(String(36), primary_key=True, default=_uuid)
    app_id = Column(String(36), ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    event_type = Column(String(100), nullable=False, index=True)
    description = Column(Text, nullable=True)
    ip_address = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False)

    application = relationship("Application", back_populates="audit_events")
    user = relationship("User")


class PasswordResetToken(ModelBase):
    __tablename__ = "password_reset_tokens"

    id = Column(String(36), primary_key=True, default=_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash = Column(String(255), nullable=False, unique=True, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False)

    user = relationship("User", back_populates="reset_tokens")


class EmailVerificationToken(ModelBase):
    __tablename__ = "email_verification_tokens"

    id = Column(String(36), primary_key=True, default=_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash = Column(String(255), nullable=False, unique=True, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False)

    user = relationship("User", back_populates="verification_tokens")


class OtpToken(ModelBase):
    __tablename__ = "otp_tokens"

    id = Column(String(36), primary_key=True, default=_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash = Column(String(255), nullable=False, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow, nullable=False)

    user = relationship("User", back_populates="otp_tokens")
