"""Shared Pydantic schemas."""

from typing import List, Optional

from pydantic import BaseModel, EmailStr, Field


class ErrorDetail(BaseModel):
    error: str
    message: str
    details: Optional[dict] = None


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    access_token_expires_in: int


class AuthResponse(BaseModel):
    user: dict
    tokens: TokenResponse
    session_id: str


class UserOut(BaseModel):
    id: str
    email: str
    is_verified: bool
    is_active: bool
    created_at: Optional[str] = None


class ApplicationOut(BaseModel):
    id: str
    name: str
    client_id: str
    allowed_origins: List[str]
    is_active: bool
    created_at: Optional[str] = None
    updated_at: Optional[str] = None


class ApplicationCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    allowed_origins: Optional[List[str]] = None


class ApplicationSecretOut(BaseModel):
    id: str
    name: str
    client_id: str
    client_secret: str
    allowed_origins: List[str]
    is_active: bool
    created_at: Optional[str] = None


class RoleOut(BaseModel):
    id: str
    name: str
    description: Optional[str] = None


class RoleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: Optional[str] = None


class PermissionOut(BaseModel):
    id: str
    name: str
    resource: Optional[str] = None
    action: Optional[str] = None
    description: Optional[str] = None


class PermissionCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    resource: Optional[str] = None
    action: Optional[str] = None
    description: Optional[str] = None


class SessionOut(BaseModel):
    id: str
    user_id: str
    is_revoked: bool
    user_agent: Optional[str] = None
    ip_address: Optional[str] = None
    created_at: Optional[str] = None
    last_activity: Optional[str] = None
    expires_at: Optional[str] = None
