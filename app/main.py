"""Flask application factory.

Wires together configuration, providers, services, middleware and routes.
Works both as a long-running server (gunicorn) and on serverless platforms
(Vercel, AWS Lambda, etc.) via a WSGI entrypoint.
"""

import logging
import os

from flask import Flask, g, jsonify

from app.core.config import Settings, load_settings
from app.core.security import get_password_service, get_token_service
from app.core.authentication import build_auth_service
from app.core.sessions import build_session_service
from app.core.permissions import PermissionService
from app.providers import create_provider
from app.services.account_service import AccountService
from app.services.application_service import ApplicationService
from app.services.email_service import create_email_sender

from app.routes.auth import bp as auth_bp
from app.routes.users import bp as users_bp
from app.routes.sessions import bp as sessions_bp
from app.routes.applications import bp as applications_bp
from app.routes.roles import bp as roles_bp
from app.routes.permissions import bp as permissions_bp
from app.routes.docs import bp as docs_bp

from app.middleware.security import register_security_middleware
from app.middleware.error_handler import register_error_handlers
from app.middleware.rate_limiting import register_rate_limiting

logger = logging.getLogger("auth-infrastructure")

IS_VERCEL = os.environ.get("VERCEL") == "1"


def create_app(settings: Settings = None) -> Flask:
    if settings is None:
        settings = load_settings()

    app = Flask(__name__)
    app.config.from_mapping(
        APP_NAME=settings.app_name,
        ENVIRONMENT=settings.environment,
        SECRET_KEY=settings.secret_key,
        APP_ID=None,  # set below
        BASE_URL=settings.base_url,
        DEBUG=settings.debug,
        IS_VERCEL=IS_VERCEL,
        OTP_CHECK=settings.otp_check,
        OTP_EXPIRY=settings.otp_expiry,
    )

    # ---- Logging ----
    logging.basicConfig(level=getattr(logging, settings.log_level.upper(), logging.INFO))
    app.logger.setLevel(logging.getLogger().level)

    # ---- Database provider ----
    provider = create_provider(settings)
    app.provider = provider

    # ---- Cryptographic services ----
    password_service = get_password_service()
    token_service = get_token_service(settings)
    app.password_service = password_service
    app.token_service = token_service

    # ---- Services ----
    auth_service = build_auth_service(settings, provider)
    session_service = build_session_service(settings, provider, token_service)
    permission_service = PermissionService(settings, provider)
    email_sender = create_email_sender(settings)
    account_service = AccountService(settings, provider, email_sender)
    application_service = ApplicationService(settings, provider, password_service)

    app.auth_service = auth_service
    app.session_service = session_service
    app.permission_service = permission_service
    app.account_service = account_service
    app.application_service = application_service

    # ---- Bootstrap default application ----
    # On serverless platforms (Vercel), the DB may not have the default app yet.
    # Wrap in try/except so a cold start doesn't crash before migrations run.
    try:
        default_app = None
        for a in application_service.list_applications():
            if a["name"] == settings.default_app_name:
                default_app = a
                break
        if default_app is None:
            created = application_service.create_application(name=settings.default_app_name)
            default_app = created
        app.config["APP_ID"] = default_app["id"]
    except Exception as exc:  # DB not migrated yet; endpoints will return 500 until ready
        app.logger.warning(f"Could not bootstrap default application: {exc}")
        app.config["APP_ID"] = None

    # ---- Blueprints ----
    app.register_blueprint(auth_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(sessions_bp)
    app.register_blueprint(applications_bp)
    app.register_blueprint(roles_bp)
    app.register_blueprint(permissions_bp)
    app.register_blueprint(docs_bp)

    # ---- Health ----
    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "service": settings.app_name, "environment": settings.environment}), 200

    # ---- Middleware ----
    register_security_middleware(app, settings)
    # In-memory rate limiting does not work across serverless instances.
    # Disable on Vercel unless explicitly enabled via VERCEL_RATE_LIMIT=1.
    if IS_VERCEL and os.environ.get("VERCEL_RATE_LIMIT") != "1":
        app.limiter = None
    else:
        register_rate_limiting(app, settings)
    register_error_handlers(app)

    logger.info("Auth infrastructure started (provider=%s, env=%s, vercel=%s)",
                settings.database_provider, settings.environment, IS_VERCEL)
    return app
