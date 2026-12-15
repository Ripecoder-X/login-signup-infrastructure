"""Multi-application business logic."""

import secrets
from typing import List, Optional

from app.core.config import Settings
from app.core.exceptions import ConflictError, NotFoundError, UnauthorizedError
from app.core.security import get_password_service
from app.providers.base import ApplicationProvider, ApplicationRecord


class ApplicationService:
    def __init__(self, settings: Settings, application_provider: ApplicationProvider,
                 password_service=None):
        self._settings = settings
        self._apps = application_provider
        self._password = password_service or get_password_service()

    def create_application(self, name: str, client_id: Optional[str] = None,
                           client_secret: Optional[str] = None,
                           allowed_origins: Optional[List[str]] = None,
                           ip_address: Optional[str] = None) -> dict:
        client_id = client_id or secrets.token_urlsafe(24)
        client_secret = client_secret or secrets.token_urlsafe(32)
        secret_hash = self._password.hash(client_secret)
        try:
            app = self._apps.create_application(
                name=name, client_id=client_id, client_secret_hash=secret_hash,
                allowed_origins=allowed_origins,
            )
        except ConflictError:
            raise ConflictError("Application name or client ID already exists")
        return {
            "id": app.id,
            "name": app.name,
            "client_id": app.client_id,
            "client_secret": client_secret,  # returned ONLY once
            "allowed_origins": app.allowed_origins,
            "is_active": app.is_active,
            "created_at": app.created_at.isoformat() if app.created_at else None,
        }

    def get_application(self, app_id: str) -> dict:
        app = self._apps.get_application(app_id)
        if not app:
            raise NotFoundError("Application not found")
        return self._summary(app)

    def get_application_by_client_id(self, client_id: str) -> dict:
        app = self._apps.get_application_by_client_id(client_id)
        if not app:
            raise NotFoundError("Application not found")
        return self._summary(app)

    def list_applications(self, limit: int = 50, offset: int = 0) -> List[dict]:
        return [self._summary(a) for a in self._apps.list_applications(limit, offset)]

    def rotate_client_secret(self, app_id: str) -> str:
        new_secret = self._apps.rotate_client_secret(app_id)
        return new_secret

    def deactivate_application(self, app_id: str) -> bool:
        return self._apps.deactivate_application(app_id)

    def verify_client_secret(self, app_id: str, client_secret: str) -> bool:
        app = self._apps.get_application(app_id)
        if not app or not app.is_active:
            return False
        return self._apps.verify_client_secret(app_id, client_secret)

    def authenticate_client(self, client_id: str, client_secret: str) -> Optional[dict]:
        """Server-to-server client credentials authentication."""
        app = self._apps.get_application_by_client_id(client_id)
        if not app or not app.is_active:
            return None
        if not self._apps.verify_client_secret(app.id, client_secret):
            return None
        return self._summary(app)

    @staticmethod
    def _summary(app: ApplicationRecord) -> dict:
        return {
            "id": app.id,
            "name": app.name,
            "client_id": app.client_id,
            "allowed_origins": app.allowed_origins,
            "is_active": app.is_active,
            "created_at": app.created_at.isoformat() if app.created_at else None,
            "updated_at": app.updated_at.isoformat() if app.updated_at else None,
        }
