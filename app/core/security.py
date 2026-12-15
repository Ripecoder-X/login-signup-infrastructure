"""Cryptographic primitives for the authentication infrastructure.

Uses established libraries only (argon2-cffi, PyJWT, secrets, cryptography).
No custom cryptographic algorithms are implemented.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import jwt
from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.config import Settings
from app.core.exceptions import UnauthorizedError


class PasswordService:
    """Argon2id password hashing and verification."""

    def __init__(self, time_cost: int = 3, memory_cost: int = 65536, parallelism: int = 4):
        self._hasher = PasswordHasher(
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=32,
            salt_len=16,
            type=Type.ID,
        )

    def hash(self, password: str) -> str:
        return self._hasher.hash(password)

    def verify(self, password: str, password_hash: str) -> bool:
        try:
            self._hasher.verify(password_hash, password)
            return True
        except VerifyMismatchError:
            return False

    def needs_rehash(self, password_hash: str) -> bool:
        try:
            return self._hasher.check_needs_rehash(password_hash)
        except Exception:
            return True


class TokenService:
    """Cryptographically secure token generation and JWT handling."""

    def __init__(self, settings: Settings):
        self._settings = settings
        self._secret = settings.secret_key.encode("utf-8")
        self._algorithm = "HS256"

    def generate_secure_token(self, length: int = 32) -> str:
        """Generate a URL-safe random token."""
        import secrets

        return secrets.token_urlsafe(length)

    def hash_token(self, token: str) -> str:
        """Hash a plaintext token for storage (never store plaintext tokens)."""
        from argon2 import PasswordHasher

        hasher = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1, hash_len=32, salt_len=16, type=Type.ID)
        return hasher.hash(token)

    def verify_token(self, plain_token: str, token_hash: str) -> bool:
        from argon2.exceptions import VerifyMismatchError
        from argon2 import PasswordHasher

        hasher = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1, hash_len=32, salt_len=16, type=Type.ID)
        try:
            hasher.verify(token_hash, plain_token)
            return True
        except VerifyMismatchError:
            return False

    def create_access_token(self, subject: str, app_id: str, expires_in: Optional[int] = None) -> str:
        """Create a short-lived JWT access token."""
        expires_in = expires_in or self._settings.access_token_expiry
        now = datetime.now(timezone.utc)
        payload: Dict[str, Any] = {
            "sub": subject,
            "app_id": app_id,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=expires_in)).timestamp()),
            "typ": "access",
        }
        return jwt.encode(payload, self._secret, algorithm=self._algorithm)

    def create_refresh_token_payload(self, subject: str, app_id: str, session_id: str, expires_in: Optional[int] = None) -> Dict[str, Any]:
        """Build a refresh token payload (signed JWT)."""
        expires_in = expires_in or self._settings.refresh_token_expiry
        now = datetime.now(timezone.utc)
        return {
            "sub": subject,
            "app_id": app_id,
            "session_id": session_id,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=expires_in)).timestamp()),
            "typ": "refresh",
        }

    def encode_refresh_token(self, payload: Dict[str, Any]) -> str:
        return jwt.encode(payload, self._secret, algorithm=self._algorithm)

    def decode_token(self, token: str) -> Dict[str, Any]:
        """Decode and verify a JWT. Raises UnauthorizedError on failure."""
        try:
            return jwt.decode(token, self._secret, algorithms=[self._algorithm])
        except jwt.ExpiredSignatureError as exc:
            raise UnauthorizedError("Token expired") from exc
        except jwt.InvalidTokenError as exc:
            raise UnauthorizedError("Invalid token") from exc

    def derive_key(self, secret_material: bytes, salt: bytes, info: bytes = b"auth-infrastructure", length: int = 32) -> bytes:
        """Derive a cryptographic key using HKDF (cryptography library)."""
        kdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info)
        return kdf.derive(secret_material)


def get_password_service() -> PasswordService:
    return PasswordService()


def get_token_service(settings: Settings) -> TokenService:
    return TokenService(settings)
