"""Authentication routes."""

from datetime import datetime, timezone, timedelta

from flask import Blueprint, current_app, jsonify, redirect, request

from app.core.exceptions import AuthError, NotFoundError, UnauthorizedError, ValidationError
from app.middleware.rate_limiting import limiter
from app.schemas.auth import (
    ChangePasswordRequest,
    ForgotPasswordRequest,
    LoginRequest,
    LogoutRequest,
    OtpRequest,
    OtpVerifyRequest,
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
    app_id = _resolve_app_id()
    email = body.email.strip().lower()

    # Validate credentials (raises if account not found or wrong password)
    user = service._users.get_user_by_email(app_id, email)
    if user is None:
        raise UnauthorizedError(
            "No account found with this email address",
            error_code="account_not_found",
            details={"email": email, "can_register": True},
        )
    if not user.is_active:
        raise UnauthorizedError("Account is inactive")
    if not service._password.verify(body.password, user.password_hash or ""):
        service._audit.store_event(app_id=app_id, user_id=user.id, event_type="login.failed",
                                   description="Failed login attempt", ip_address=request.remote_addr)
        raise UnauthorizedError("Invalid password")

    # If OTP check is enabled, issue a challenge + send OTP instead of tokens
    if current_app.config.get("OTP_CHECK", False):
        otp_code = current_app.provider.create_otp_token(app_id=app_id, user_id=user.id)
        # Send OTP via email
        try:
            body_text = (
                f"Your login OTP code is: {otp_code}\n"
                f"This code expires in {current_app.config.get('OTP_EXPIRY', 300) // 60} minutes.\n"
                f"If you did not request this, ignore this email."
            )
            current_app.account_service._email.send(
                to=user.email,
                subject="Your login OTP code",
                body=body_text,
            )
        except Exception:
            pass
        # Create a short-lived challenge JWT containing user_id + app_id
        token_service: TokenService = current_app.token_service
        from datetime import datetime, timezone, timedelta
        import jwt
        now = datetime.now(timezone.utc)
        challenge_payload = {
            "sub": user.id,
            "app_id": app_id,
            "typ": "otp_challenge",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=current_app.config.get("OTP_EXPIRY", 300))).timestamp()),
        }
        challenge = jwt.encode(challenge_payload, current_app.config["SECRET_KEY"], algorithm="HS256")
        service._audit.store_event(app_id=app_id, user_id=user.id, event_type="login.otp_sent",
                                   description="OTP sent for login", ip_address=request.remote_addr)
        return jsonify({"otp_required": True, "challenge": challenge}), 200

    # Normal login path (OTP disabled)
    result = service.login(
        app_id=app_id,
        email=body.email,
        password=body.password,
        user_agent=request.headers.get("User-Agent"),
        ip_address=request.remote_addr,
    )
    return jsonify(AuthResponse(**result).model_dump()), 200


@bp.post("/verify-otp")
@limiter.limit("10/minute")
def verify_otp():
    body = _json_body(OtpVerifyRequest)
    app_id = _resolve_app_id()

    # Decode challenge JWT to get user_id
    import jwt
    try:
        payload = jwt.decode(
            body.challenge,
            current_app.config["SECRET_KEY"],
            algorithms=["HS256"],
        )
    except jwt.ExpiredSignatureError:
        raise UnauthorizedError("OTP challenge expired")
    except jwt.InvalidTokenError:
        raise UnauthorizedError("Invalid OTP challenge")

    if payload.get("typ") != "otp_challenge":
        raise UnauthorizedError("Invalid OTP challenge type")

    user_id = payload["sub"]
    # Verify app_id matches
    if payload.get("app_id") != app_id:
        raise UnauthorizedError("Invalid OTP challenge")

    # Verify the OTP code
    verified_user_id = current_app.provider.verify_otp_token(app_id=app_id, token=body.otp_code)
    if not verified_user_id or verified_user_id != user_id:
        service = current_app.auth_service
        service._audit.store_event(app_id=app_id, user_id=user_id, event_type="login.otp_failed",
                                   description="Failed OTP verification", ip_address=request.remote_addr)
        raise UnauthorizedError("Invalid or expired OTP code")

    # OTP valid — issue tokens via normal login path (skip password re-check)
    service = current_app.auth_service
    user = service._users.get_user_by_id(app_id, user_id)
    if not user or not user.is_active:
        raise UnauthorizedError("Invalid credentials")

    # Create session
    session = service._sessions.create_session(
        app_id=app_id, user_id=user.id, refresh_token_hash="",
        user_agent=request.headers.get("User-Agent"), ip_address=request.remote_addr,
        expires_in=service._settings.session_expiry,
    )
    refresh_token = service._tokens.encode_refresh_token(
        service._tokens.create_refresh_token_payload(subject=user.id, app_id=app_id, session_id=session.id)
    )
    refresh_hash = service._tokens.hash_token(refresh_token)
    service._refresh_tokens.create_refresh_token(
        app_id=app_id, session_id=session.id, token_hash=refresh_hash,
        expires_in=service._settings.refresh_token_expiry,
    )
    access_token = service._tokens.create_access_token(subject=user.id, app_id=app_id)
    service._sessions.update_session_activity(app_id, session.id)
    service._audit.store_event(app_id=app_id, user_id=user.id, event_type="login.success",
                               description="User logged in via OTP", ip_address=request.remote_addr)

    return jsonify(AuthResponse(**{
        "user": {
            "id": user.id,
            "email": user.email,
            "is_verified": user.is_verified,
            "is_active": user.is_active,
            "created_at": user.created_at.isoformat() if user.created_at else None,
        },
        "tokens": {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "access_token_expires_in": service._settings.access_token_expiry,
        },
        "session_id": session.id,
    }).model_dump()), 200


@bp.post("/resend-otp")
@limiter.limit("5/minute")
def resend_otp():
    import jwt
    from datetime import datetime, timezone, timedelta
    data = request.get_json(silent=True) or {}
    challenge = data.get("challenge", "")
    if not challenge:
        raise UnauthorizedError("Missing OTP challenge")

    try:
        payload = jwt.decode(
            challenge,
            current_app.config["SECRET_KEY"],
            algorithms=["HS256"],
        )
    except jwt.ExpiredSignatureError:
        raise UnauthorizedError("OTP challenge expired")
    except jwt.InvalidTokenError:
        raise UnauthorizedError("Invalid OTP challenge")

    if payload.get("typ") != "otp_challenge":
        raise UnauthorizedError("Invalid OTP challenge type")

    app_id = payload.get("app_id")
    user_id = payload.get("sub")
    if not app_id or not user_id:
        raise UnauthorizedError("Invalid OTP challenge")

    # Generate and send a new OTP
    otp_code = current_app.provider.create_otp_token(app_id=app_id, user_id=user_id)
    user = service._users.get_user_by_id(app_id, user_id) if False else None
    # Fetch user via auth service helper
    auth_svc = current_app.auth_service
    user = auth_svc._users.get_user_by_id(app_id, user_id)
    if not user:
        raise UnauthorizedError("User not found")

    try:
        body_text = (
            f"Your new login OTP code is: {otp_code}\n"
            f"This code expires in {current_app.config.get('OTP_EXPIRY', 300) // 60} minutes.\n"
            f"If you did not request this, ignore this email."
        )
        current_app.account_service._email.send(
            to=user.email,
            subject="Your new login OTP code",
            body=body_text,
        )
    except Exception:
        pass

    auth_svc._audit.store_event(app_id=app_id, user_id=user_id, event_type="login.otp_resent",
                                description="OTP resent for login", ip_address=request.remote_addr)
    return jsonify({"message": "A new OTP code has been sent"}), 200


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


@bp.get("/reset-password")
def reset_password_redirect():
    token = request.args.get("token", "")
    return redirect(f"http://127.0.0.1:3000/api/v1/auth/reset-password?token={token}", code=302)
