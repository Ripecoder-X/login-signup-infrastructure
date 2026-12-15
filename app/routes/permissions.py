"""Permission routes (RBAC)."""

from flask import Blueprint, current_app, g, jsonify, request

from app.core.exceptions import AuthError, ValidationError
from app.middleware.auth_middleware import require_auth, require_permission
from app.schemas import ErrorDetail, PermissionCreate, PermissionOut

bp = Blueprint("permissions", __name__, url_prefix="/api/v1/permissions")


@bp.errorhandler(AuthError)
def _handle_auth_error(err: AuthError):
    return jsonify(ErrorDetail(error=err.error_code, message=err.message, details=err.details).model_dump()), err.status_code


@bp.get("")
@require_auth
def list_permissions():
    service = current_app.permission_service
    perms = service.list_permissions(app_id=g.current_user["app_id"])
    return jsonify([PermissionOut(**p).model_dump() for p in perms]), 200


@bp.post("")
@require_auth
def create_permission():
    data = request.get_json(silent=True) or {}
    try:
        body = PermissionCreate.model_validate(data)
    except Exception as exc:
        raise ValidationError("Invalid request body", details={"errors": str(exc)})
    service = current_app.permission_service
    perm = service.create_permission(
        app_id=g.current_user["app_id"], name=body.name, resource=body.resource,
        action=body.action, description=body.description,
    )
    return jsonify(PermissionOut(**perm).model_dump()), 201


@bp.post("/<role_id>/grant/<permission_id>")
@require_auth
@require_permission("roles.write")
def grant_permission(role_id, permission_id):
    service = current_app.permission_service
    ok = service.grant_permission_to_role(app_id=g.current_user["app_id"], role_id=role_id, permission_id=permission_id)
    return jsonify({"granted": ok}), 200


@bp.get("/me")
@require_auth
def my_permissions():
    service = current_app.permission_service
    perms = service.user_permissions(app_id=g.current_user["app_id"], user_id=g.current_user["user_id"])
    return jsonify({"permissions": perms}), 200
