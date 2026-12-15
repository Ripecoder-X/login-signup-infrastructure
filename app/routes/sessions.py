"""Session routes."""

from flask import Blueprint, current_app, g, jsonify, request

from app.core.exceptions import AuthError
from app.middleware.auth_middleware import require_auth
from app.schemas import ErrorDetail, SessionOut

bp = Blueprint("sessions", __name__, url_prefix="/api/v1/sessions")


@bp.errorhandler(AuthError)
def _handle_auth_error(err: AuthError):
    return jsonify(ErrorDetail(error=err.error_code, message=err.message, details=err.details).model_dump()), err.status_code


@bp.get("")
@require_auth
def list_sessions():
    service = current_app.session_service
    records = service.list_sessions(app_id=g.current_user["app_id"], user_id=g.current_user["user_id"])
    return jsonify([SessionOut(**r).model_dump() for r in records]), 200


@bp.delete("/<session_id>")
@require_auth
def revoke_session(session_id):
    service = current_app.session_service
    ok = service.revoke_session(app_id=g.current_user["app_id"], session_id=session_id)
    if not ok:
        from app.core.exceptions import NotFoundError
        raise NotFoundError("Session not found")
    return jsonify({"message": "Session revoked"}), 200


@bp.delete("")
@require_auth
def revoke_all_sessions():
    service = current_app.session_service
    count = service.revoke_all_sessions(app_id=g.current_user["app_id"], user_id=g.current_user["user_id"])
    return jsonify({"message": f"{count} sessions revoked", "revoked": count}), 200
