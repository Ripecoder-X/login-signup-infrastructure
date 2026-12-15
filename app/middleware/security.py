"""Security middleware: CORS, HTTP security headers, request ID."""

from flask import g, request

from app.core.config import Settings


def register_security_middleware(app, settings: Settings) -> None:
    from flask_cors import CORS

    origins = settings.cors_origins
    CORS(
        app,
        resources={r"/api/*": {"origins": origins}},
        supports_credentials=True,
        allow_headers=["Content-Type", "Authorization"],
        methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    )

    @app.after_request
    def _security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        if settings.is_production:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        # Remove server fingerprinting where possible
        response.headers.pop("Server", None)
        return response

    @app.before_request
    def _set_request_id():
        g.request_id = request.headers.get("X-Request-ID") or _short_id()

    def _short_id() -> str:
        import secrets
        return secrets.token_hex(8)
