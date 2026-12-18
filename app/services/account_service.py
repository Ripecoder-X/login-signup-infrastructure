"""Account lifecycle: email verification and password recovery."""

from app.core.config import Settings
from app.core.exceptions import NotFoundError, UnauthorizedError, ValidationError
from app.core.security import get_password_service
from app.services.email_service import EmailSender


class AccountService:
    def __init__(self, settings: Settings, provider, email_sender: EmailSender):
        self._settings = settings
        self._provider = provider
        self._email = email_sender
        self._password = get_password_service()

    def request_email_verification(self, app_id: str, user_id: str,
                                   base_url: str, ip_address: str = None) -> None:
        token = self._provider.create_email_verification_token(app_id, user_id)
        verify_url = f"{base_url.rstrip('/')}/api/v1/auth/verify-email?token={token}"
        body = (
            f"Please verify your email by clicking the following link:\n{verify_url}\n"
            f"This link expires in {self._settings.email_verification_expiry // 60} minutes."
        )
        user = self._provider.get_user_by_id(app_id, user_id)
        if not user:
            raise NotFoundError("User not found")
        self._email.send(to=user.email, subject="Verify your email address", body=body)

    def verify_email(self, app_id: str, token: str) -> bool:
        user_id = self._provider.verify_email_token(app_id, token)
        if not user_id:
            raise UnauthorizedError("Invalid or expired verification token")
        return True

    def resend_email_verification(self, app_id: str, user_id: str,
                                  base_url: str) -> None:
        token = self._provider.resend_email_verification(app_id, user_id)
        verify_url = f"{base_url.rstrip('/')}/api/v1/auth/verify-email?token={token}"
        body = f"Please verify your email by clicking:\n{verify_url}"
        user = self._provider.get_user_by_id(app_id, user_id)
        if not user:
            raise NotFoundError("User not found")
        self._email.send(to=user.email, subject="Verify your email address", body=body)

    def forgot_password(self, app_id: str, email: str, base_url: str,
                        ip_address: str = None) -> None:
        user = self._provider.get_user_by_email(app_id, email)
        if not user:
            raise UnauthorizedError(
                "No account found with this email address",
                error_code="account_not_found",
                details={"email": email, "can_register": True},
            )
        if not user.is_active:
            raise UnauthorizedError("Account is inactive")
        token = self._provider.create_password_reset_token(app_id, user.id)
        reset_url = f"{base_url.rstrip('/')}/api/v1/auth/reset-password?token={token}"
        body = (
            f"You requested a password reset. Click the link to set a new password:\n{reset_url}\n"
            f"This link expires in {self._settings.password_reset_expiry // 60} minutes.\n"
            f"If you did not request this, ignore this email."
        )
        self._email.send(to=user.email, subject="Reset your password", body=body)

    def reset_password(self, app_id: str, token: str, new_password: str) -> None:
        if len(new_password) < 8:
            raise ValidationError("Password must be at least 8 characters")
        user_id = self._provider.verify_password_reset_token(app_id, token)
        if not user_id:
            raise UnauthorizedError("Invalid or expired reset token")
        self._provider.consume_password_reset_token(app_id, token)
        new_hash = self._password.hash(new_password)
        if not self._provider.reset_password(app_id, user_id, new_hash):
            raise NotFoundError("User not found")
