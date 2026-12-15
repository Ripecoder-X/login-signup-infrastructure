"""User routes."""

from flask import Blueprint, current_app, g, jsonify, request

from app.core.exceptions import AuthError
from app.middleware.auth_middleware import require_auth
from app.schemas import ErrorDetail, UserOut
from app.schemas.auth import ChangePasswordRequest, UpdateUserRequest

bp = Blueprint("users", __name__, url_prefix="/api/v1/users")


@bp.errorhandler(AuthError)
def _handle_auth_error(err: AuthError):
    return jsonify(ErrorDetail(error=err.error_code, message=err.message, details=err.details).model_dump()), err.status_code


@bp.get("/me")
@require_auth
def get_me():
    service = current_app.auth_service
    user = service.get_user(app_id=g.current_user["app_id"], user_id=g.current_user["user_id"])
    return jsonify(UserOut(**user).model_dump()), 200


@bp.patch("/me")
@require_auth
def update_me():
    from app.core.exceptions import ValidationError
    data = request.get_json(silent=True) or {}
    try:
        body = UpdateUserRequest.model_validate(data)
    except Exception as exc:
        raise ValidationError("Invalid request body", details={"errors": str(exc)})
    service = current_app.auth_service
    fields = body.model_dump(exclude_unset=True)
    user = service.update_user(
        app_id=g.current_user["app_id"],
        user_id=g.current_user["user_id"],
        fields=fields,
        ip_address=request.remote_addr,
    )
    return jsonify(UserOut(**user).model_dump()), 200


@bp.delete("/me")
@require_auth
def delete_me():
    service = current_app.auth_service
    service.delete_user(
        app_id=g.current_user["app_id"],
        user_id=g.current_user["user_id"],
        ip_address=request.remote_addr,
    )
    return jsonify({"message": "Account deleted"}), 200


@bp.post("/me/change-password")
@require_auth
def change_password():
    from app.core.exceptions import ValidationError
    data = request.get_json(silent=True) or {}
    try:
        body = ChangePasswordRequest.model_validate(data)
    except Exception as exc:
        raise ValidationError("Invalid request body", details={"errors": str(exc)})
    service = current_app.auth_service
    if not service.verify_password(g.current_user["app_id"], g.current_user["user_id"], body.current_password):
        raise AuthError("Invalid current password", status_code=401, error_code="invalid_credentials")
    service.update_user(
        app_id=g.current_user["app_id"],
        user_id=g.current_user["user_id"],
        fields={"password": body.new_password},
        ip_address=request.remote_addr,
    )
    return jsonify({"message": "Password changed"}), 200
