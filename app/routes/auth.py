"""Authentication routes."""

from flask import Blueprint, current_app, jsonify, request

from app.core.exceptions import AuthError, NotFoundError
from app.middleware.rate_limiting import limiter
from app.schemas.auth import (
    ChangePasswordRequest,
    ForgotPasswordRequest,
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    RegisterRequest,
    ResetPasswordRequest,
    UpdateUserRequest,
    VerifyEmailRequest,
)
from app.schemas import AuthResponse, ErrorDetail, TokenResponse, UserOut

bp = Blueprint("auth", __name__, url_prefix="/api/v1/auth")


def _json_body(schema_class):
    data = request.get_json(silent=True) or {}
    try:
        return schema_class.model_validate(data)
    except Exception as exc:  # pydantic ValidationError
        from app.core.exceptions import ValidationError
        raise ValidationError("Invalid request body", details={"errors": str(exc)})


def _resolve_app_id() -> str:
    """Resolve the target application from the X-App-Id header or fall back
    to the deployment's default application. The header may carry either the
    application's client_id or its id."""
    app_id_header = request.headers.get("X-App-Id")
    if app_id_header:
        app_service = current_app.application_service
        app = None
        try:
            app = app_service.get_application_by_client_id(app_id_header)
        except NotFoundError:
            app = None
        if not app:
            app = app_service.get_application(app_id_header)
        if not app or not app["is_active"]:
            raise NotFoundError("Application not found or inactive")
        return app["id"]
    app_id = current_app.config["APP_ID"]
    if app_id is None:
        raise NotFoundError(
            "No default application bootstrapped. Run database migrations "
            "(alembic upgrade head) and supply an X-App-Id header."
        )
    return app_id


@bp.errorhandler(AuthError)
def _handle_auth_error(err: AuthError):
    return jsonify(ErrorDetail(error=err.error_code, message=err.message, details=err.details).model_dump()), err.status_code


@bp.post("/register")
@limiter.limit("10/minute")
def register():
    body = _json_body(RegisterRequest)
    service = current_app.auth_service
    base_url = current_app.config.get("BASE_URL", "")
    result = service.register(
        app_id=_resolve_app_id(),
        email=body.email,
        password=body.password,
        ip_address=request.remote_addr,
    )
    # request email verification email asynchronously (fire and forget via service)
    try:
        current_app.account_service.request_email_verification(
            app_id=_resolve_app_id(),
            user_id=result["user"]["id"],
            base_url=base_url,
        )
    except Exception:
        # Email delivery must not block registration
        pass
    return jsonify(result), 201


@bp.post("/login")
@limiter.limit("10/minute")
def login():
    body = _json_body(LoginRequest)
    service = current_app.auth_service
    result = service.login(
        app_id=_resolve_app_id(),
        email=body.email,
        password=body.password,
        user_agent=request.headers.get("User-Agent"),
        ip_address=request.remote_addr,
    )
    return jsonify(AuthResponse(**result).model_dump()), 200


@bp.post("/logout")
def logout():
    _ = _json_body(LogoutRequest)
    service = current_app.auth_service
    session_id = request.get_json().get("session_id")
    service.logout(app_id=_resolve_app_id(), session_id=session_id, ip_address=request.remote_addr)
    return jsonify({"message": "Logged out"}), 200


@bp.post("/refresh")
def refresh():
    body = _json_body(RefreshRequest)
    service = current_app.auth_service
    result = service.refresh(
        app_id=_resolve_app_id(),
        refresh_token=body.refresh_token,
        ip_address=request.remote_addr,
    )
    return jsonify(AuthResponse(**result).model_dump()), 200


@bp.post("/forgot-password")
@limiter.limit("5/minute")
def forgot_password():
    body = _json_body(ForgotPasswordRequest)
    service = current_app.account_service
    base_url = current_app.config.get("BASE_URL", "")
    service.forgot_password(
        app_id=_resolve_app_id(),
        email=body.email,
        base_url=base_url,
        ip_address=request.remote_addr,
    )
    return jsonify({"message": "If an account exists, a reset link has been sent"}), 200


@bp.post("/reset-password")
@limiter.limit("5/minute")
def reset_password():
    body = _json_body(ResetPasswordRequest)
    service = current_app.account_service
    service.reset_password(
        app_id=_resolve_app_id(),
        token=body.token,
        new_password=body.password,
    )
    return jsonify({"message": "Password has been reset"}), 200


@bp.post("/verify-email")
@limiter.limit("5/minute")
def verify_email():
    body = _json_body(VerifyEmailRequest)
    service = current_app.account_service
    service.verify_email(app_id=_resolve_app_id(), token=body.token)
    return jsonify({"message": "Email verified"}), 200
