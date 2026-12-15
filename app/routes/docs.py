"""API documentation routes.

Serves the OpenAPI specification and a Swagger UI. Swagger UI is loaded from a
CDN so no additional Python dependency is required. For fully offline
deployments, host the Swagger UI static files yourself and point the
`SWAGGER_UI_CDN` environment variable (not implemented here) at them.
"""

from flask import Blueprint, current_app, jsonify, render_template_string

from app.core.exceptions import AuthError

bp = Blueprint("docs", __name__)


@bp.errorhandler(AuthError)
def _handle_auth_error(err: AuthError):
    from app.schemas import ErrorDetail
    return (
        jsonify(ErrorDetail(error=err.error_code, message=err.message, details=err.details).model_dump()),
        err.status_code,
    )


# Minimal Swagger UI HTML. Replace the CDN URL with self-hosted assets for
# air-gapped / offline deployments.
_SWAGGER_UI_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>{{ app_name }} - API Documentation</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css"/>
</head>
<body><div id="swagger-ui"></div>
<script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
<script>
  window.onload = function() {
    const ui = SwaggerUIBundle({
      url: "{{ spec_url }}",
      dom_id: '#swagger-ui',
      presets: [SwaggerUIBundle.presets.apis],
      layout: "StandaloneLayout",
    });
    window.ui = ui;
  };
</script>
</body>
</html>"""


@bp.get("/docs")
def docs():
    return render_template_string(
        _SWAGGER_UI_HTML,
        app_name=current_app.config.get("APP_NAME", "Auth Infrastructure"),
        spec_url="/api/v1/openapi.yaml",
    )


@bp.get("/api/v1/openapi.yaml")
def openapi_spec():
    import os
    spec_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "..", "docs", "openapi.yaml")
    spec_path = os.path.abspath(spec_path)
    with open(spec_path, "r") as f:
        content = f.read()
    return current_app.response_class(content, mimetype="text/yaml")
