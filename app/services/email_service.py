"""Email provider abstraction.

Implementations:
- smtp: real SMTP delivery
- log: writes to application log (development)
- test: captures messages in memory (testing)

Developers can swap in their own provider by implementing the
EmailSender interface.
"""

import smtplib
from email.message import EmailMessage
from typing import List, Optional

from app.core.config import Settings
from app.core.exceptions import ConfigurationError


class EmailSender:
    def send(self, to: str, subject: str, body: str, html: Optional[str] = None) -> None:
        raise NotImplementedError


class SmtpEmailSender(EmailSender):
    def __init__(self, settings: Settings):
        self._settings = settings

    def send(self, to: str, subject: str, body: str, html: Optional[str] = None) -> None:
        s = self._settings
        if not s.smtp_host or not s.smtp_user or not s.smtp_password:
            raise ConfigurationError("SMTP not fully configured")
        msg = EmailMessage()
        msg["From"] = f"{s.email_from_name} <{s.email_from}>"
        msg["To"] = to
        msg["Subject"] = subject
        msg.set_content(body)
        if html:
            msg.add_alternative(html, subtype="html")
        with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=10) as server:
            if s.smtp_use_tls:
                server.starttls()
            server.login(s.smtp_user, s.smtp_password)
            server.send_message(msg)


class LogEmailSender(EmailSender):
    def __init__(self, settings: Settings):
        self._settings = settings

    def send(self, to: str, subject: str, body: str, html: Optional[str] = None) -> None:
        import logging
        logging.getLogger("auth.email").info(
            "EMAIL to=%s subject=%s body=%s", to, subject, body
        )


class TestEmailSender(EmailSender):
    """In-memory capture for tests."""

    def __init__(self):
        self.messages: List[dict] = []

    def send(self, to: str, subject: str, body: str, html: Optional[str] = None) -> None:
        self.messages.append({"to": to, "subject": subject, "body": body, "html": html})


def create_email_sender(settings: Settings) -> EmailSender:
    provider = settings.email_provider.lower()
    if provider == "smtp":
        return SmtpEmailSender(settings)
    if provider == "log":
        return LogEmailSender(settings)
    if provider == "test":
        return TestEmailSender()
    raise ConfigurationError(f"Unsupported email provider: {provider}")
