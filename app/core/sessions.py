"""Session business logic."""

from datetime import datetime, timezone
from typing import List, Optional

from app.core.config import Settings
from app.core.exceptions import NotFoundError, UnauthorizedError
from app.core.security import TokenService
from app.providers.base import SessionProvider, SessionRecord


class SessionService:
    def __init__(self, settings: Settings, session_provider: SessionProvider,
                 token_service: TokenService):
        self._settings = settings
        self._sessions = session_provider
        self._tokens = token_service

    def list_sessions(self, app_id: str, user_id: str) -> List[dict]:
        records = self._sessions.list_user_sessions(app_id, user_id)
        return [self._session_summary(r) for r in records]

    def revoke_session(self, app_id: str, session_id: str) -> bool:
        return self._sessions.revoke_session(app_id, session_id)

    def revoke_all_sessions(self, app_id: str, user_id: str) -> int:
        return self._sessions.revoke_all_sessions_for_user(app_id, user_id)

    def get_session(self, app_id: str, session_id: str) -> Optional[dict]:
        record = self._sessions.get_session(app_id, session_id)
        return self._session_summary(record) if record else None

    def cleanup_expired(self) -> int:
        return self._sessions.cleanup_expired_sessions()

    @staticmethod
    def _session_summary(record: SessionRecord) -> dict:
        return {
            "id": record.id,
            "user_id": record.user_id,
            "is_revoked": record.is_revoked,
            "user_agent": record.user_agent,
            "ip_address": record.ip_address,
            "created_at": record.created_at.isoformat() if record.created_at else None,
            "last_activity": record.last_activity.isoformat() if record.last_activity else None,
            "expires_at": record.expires_at.isoformat() if record.expires_at else None,
        }


def build_session_service(settings: Settings, provider, token_service: TokenService) -> SessionService:
    return SessionService(
        settings=settings,
        session_provider=provider,
        token_service=token_service,
    )
