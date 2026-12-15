"""Global error handlers returning consistent JSON responses."""

from flask import jsonify, request

from app.core.exceptions import AuthError
from app.schemas import ErrorDetail


def register_error_handlers(app) -> None:
    @app.errorhandler(AuthError)
    def _handle_auth_error(err: AuthError):
        return (
            jsonify(ErrorDetail(error=err.error_code, message=err.message, details=err.details).model_dump()),
            err.status_code,
        )

    @app.errorhandler(400)
    def _handle_400(err):
        return (
            jsonify(ErrorDetail(error="bad_request", message="Invalid request").model_dump()),
            400,
        )

    @app.errorhandler(401)
    def _handle_401(err):
        return (
            jsonify(ErrorDetail(error="unauthorized", message="Authentication required").model_dump()),
            401,
        )

    @app.errorhandler(403)
    def _handle_403(err):
        return (
            jsonify(ErrorDetail(error="forbidden", message="Insufficient permissions").model_dump()),
            403,
        )

    @app.errorhandler(404)
    def _handle_404(err):
        return (
            jsonify(ErrorDetail(error="not_found", message="Resource not found").model_dump()),
            404,
        )

    @app.errorhandler(405)
    def _handle_405(err):
        return (
            jsonify(ErrorDetail(error="method_not_allowed", message="Method not allowed").model_dump()),
            405,
        )

    @app.errorhandler(429)
    def _handle_429(err):
        return (
            jsonify(ErrorDetail(error="rate_limited", message="Too many requests").model_dump()),
            429,
        )

    @app.errorhandler(500)
    def _handle_500(err):
        # Never leak internals in production
        return (
            jsonify(ErrorDetail(error="internal_server_error", message="An unexpected error occurred").model_dump()),
            500,
        )

    @app.errorhandler(Exception)
    def _handle_unexpected(err):
        # Log but do not leak
        app.logger.exception("Unhandled exception: %s", err)
        return (
            jsonify(ErrorDetail(error="internal_server_error", message="An unexpected error occurred").model_dump()),
            500,
        )
