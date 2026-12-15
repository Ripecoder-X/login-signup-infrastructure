"""Role routes (RBAC)."""

from flask import Blueprint, current_app, g, jsonify, request

from app.core.exceptions import AuthError, ValidationError
from app.middleware.auth_middleware import require_auth
from app.schemas import ErrorDetail, RoleCreate, RoleOut

bp = Blueprint("roles", __name__, url_prefix="/api/v1/roles")


@bp.errorhandler(AuthError)
def _handle_auth_error(err: AuthError):
    return jsonify(ErrorDetail(error=err.error_code, message=err.message, details=err.details).model_dump()), err.status_code


@bp.get("")
@require_auth
def list_roles():
    service = current_app.permission_service
    roles = service.list_roles(app_id=g.current_user["app_id"])
    return jsonify([RoleOut(**r).model_dump() for r in roles]), 200


@bp.post("")
@require_auth
def create_role():
    data = request.get_json(silent=True) or {}
    try:
        body = RoleCreate.model_validate(data)
    except Exception as exc:
        raise ValidationError("Invalid request body", details={"errors": str(exc)})
    service = current_app.permission_service
    role = service.create_role(app_id=g.current_user["app_id"], name=body.name, description=body.description)
    return jsonify(RoleOut(**role).model_dump()), 201


@bp.post("/<user_id>/assign-role")
@require_auth
def assign_role(user_id):
    data = request.get_json(silent=True) or {}
    role_id = data.get("role_id")
    if not role_id:
        raise ValidationError("role_id is required")
    service = current_app.permission_service
    ok = service.assign_role(app_id=g.current_user["app_id"], user_id=user_id, role_id=role_id)
    return jsonify({"assigned": ok}), 200


@bp.delete("/<user_id>/roles/<role_id>")
@require_auth
def remove_role(user_id, role_id):
    service = current_app.permission_service
    ok = service.remove_role(app_id=g.current_user["app_id"], user_id=user_id, role_id=role_id)
    return jsonify({"removed": ok}), 200


@bp.get("/<user_id>/roles")
@require_auth
def user_roles(user_id):
    service = current_app.permission_service
    roles = service.get_user_roles(app_id=g.current_user["app_id"], user_id=user_id)
    return jsonify([RoleOut(**r).model_dump() for r in roles]), 200
