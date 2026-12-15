"""Application routes (multi-application management)."""

from flask import Blueprint, current_app, g, jsonify, request

from app.core.exceptions import AuthError
from app.middleware.auth_middleware import require_auth
from app.schemas import (
    ApplicationCreate,
    ApplicationOut,
    ApplicationSecretOut,
    ErrorDetail,
)

bp = Blueprint("applications", __name__, url_prefix="/api/v1/applications")


@bp.errorhandler(AuthError)
def _handle_auth_error(err: AuthError):
    return jsonify(ErrorDetail(error=err.error_code, message=err.message, details=err.details).model_dump()), err.status_code


@bp.post("")
def create_application():
    from app.core.exceptions import ValidationError
    data = request.get_json(silent=True) or {}
    try:
        body = ApplicationCreate.model_validate(data)
    except Exception as exc:
        raise ValidationError("Invalid request body", details={"errors": str(exc)})
    service = current_app.application_service
    result = service.create_application(
        name=body.name,
        client_id=body.client_id,
        client_secret=body.client_secret,
        allowed_origins=body.allowed_origins,
        ip_address=request.remote_addr,
    )
    return jsonify(ApplicationSecretOut(**result).model_dump()), 201


@bp.get("")
@require_auth
def list_applications():
    service = current_app.application_service
    apps = service.list_applications()
    return jsonify([ApplicationOut(**a).model_dump() for a in apps]), 200


@bp.get("/<app_id>")
@require_auth
def get_application(app_id):
    service = current_app.application_service
    app = service.get_application(app_id)
    return jsonify(ApplicationOut(**app).model_dump()), 200


@bp.post("/<app_id>/rotate-secret")
@require_auth
def rotate_secret(app_id):
    service = current_app.application_service
    new_secret = service.rotate_client_secret(app_id)
    return jsonify({"client_secret": new_secret}), 200
