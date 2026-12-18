"""Custom exceptions for the authentication infrastructure."""

from typing import Any, Dict, Optional


class AuthError(Exception):
    """Base exception for authentication errors."""

    def __init__(
        self,
        message: str,
        status_code: int = 400,
        error_code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code or self.__class__.__name__
        self.details = details or {}

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "error": self.error_code,
            "message": self.message,
        }
        if self.details:
            payload["details"] = self.details
        return payload


class ValidationError(AuthError):
    """Raised when input validation fails."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(message, status_code=400, error_code="validation_error", details=details)


class NotFoundError(AuthError):
    """Raised when a resource is not found."""

    def __init__(self, message: str = "Resource not found"):
        super().__init__(message, status_code=404, error_code="not_found")


class UnauthorizedError(AuthError):
    """Raised when authentication is required or failed."""

    def __init__(
        self,
        message: str = "Unauthorized",
        error_code: Optional[str] = "unauthorized",
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message, status_code=401, error_code=error_code, details=details)


class ForbiddenError(AuthError):
    """Raised when the authenticated principal lacks permission."""

    def __init__(self, message: str = "Forbidden"):
        super().__init__(message, status_code=403, error_code="forbidden")


class ConflictError(AuthError):
    """Raised when a resource conflict occurs (e.g. duplicate email)."""

    def __init__(self, message: str):
        super().__init__(message, status_code=409, error_code="conflict")


class RateLimitedError(AuthError):
    """Raised when a rate limit is exceeded."""

    def __init__(self, message: str = "Too many requests"):
        super().__init__(message, status_code=429, error_code="rate_limited")


class NotSupportedError(AuthError):
    """Raised by a provider adapter when an operation is not supported."""

    def __init__(self, message: str):
        super().__init__(message, status_code=501, error_code="not_supported")


class ConfigurationError(AuthError):
    """Raised when configuration is invalid or missing."""

    def __init__(self, message: str):
        super().__init__(message, status_code=500, error_code="configuration_error")


class ProviderError(AuthError):
    """Raised when a provider adapter fails."""

    def __init__(self, message: str):
        super().__init__(message, status_code=502, error_code="provider_error")
