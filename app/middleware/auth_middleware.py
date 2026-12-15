"""Authentication middleware: JWT verification and current-user injection."""

from typing import Optional

from functools import wraps

from flask import g, request

from app.core.exceptions import UnauthorizedError
from app.core.permissions import PermissionService
from app.core.security import TokenService
from flask import current_app, g, request


def _get_bearer_token() -> Optional[str]:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return auth[7:].strip()


def require_auth(view):
    """Decorator: require a valid access token. Injects g.current_user."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        token = _get_bearer_token()
        if not token:
            raise UnauthorizedError("Missing access token")
        token_service: TokenService = current_app_token_service()
        payload = token_service.decode_token(token)
        if payload.get("typ") != "access":
            raise UnauthorizedError("Invalid token type")
        g.current_user = {
            "user_id": payload["sub"],
            "app_id": payload["app_id"],
        }
        return view(*args, **kwargs)

    return wrapped


def current_app_token_service():
    from flask import current_app
    return current_app.token_service


def require_permission(permission_name: str):
    """Decorator: require a valid access token and a specific permission."""

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            token = _get_bearer_token()
            if not token:
                raise UnauthorizedError("Missing access token")
            token_service: TokenService = current_app_token_service()
            payload = token_service.decode_token(token)
            if payload.get("typ") != "access":
                raise UnauthorizedError("Invalid token type")
            user_id = payload["sub"]
            app_id = payload["app_id"]
            g.current_user = {"user_id": user_id, "app_id": app_id}
            permission_service: "PermissionService" = current_app.permission_service
            if not permission_service.user_has_permission(app_id, user_id, permission_name):
                from app.core.exceptions import ForbiddenError
                raise ForbiddenError(f"Missing permission: {permission_name}")
            return view(*args, **kwargs)

        return wrapped

    return decorator


# Imported lazily to avoid circularity

