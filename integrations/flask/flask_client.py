"""Flask example: delegate authentication to the auth infrastructure.

This shows how an existing Flask application can verify the auth backend's
access token and protect its own routes without re-implementing auth logic.
"""

import os
from functools import wraps

import requests
from flask import Flask, request, jsonify, g

AUTH_BASE_URL = os.environ.get("AUTH_BASE_URL", "http://localhost:8000")
APP_ID = os.environ.get("AUTH_APP_ID")  # optional, targets a specific app


def verify_access_token(token):
    """Verify an access token by calling the auth backend's /users/me."""
    try:
        resp = requests.get(
            f"{AUTH_BASE_URL}/api/v1/users/me",
            headers={"Authorization": f"Bearer {token}"},
            timeout=5,
        )
    except requests.RequestException:
        return None
    if resp.status_code == 200:
        return resp.json()
    return None


def require_auth(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return jsonify({"error": "unauthorized", "message": "Missing token"}), 401
        token = auth[7:].strip()
        user = verify_access_token(token)
        if not user:
            return jsonify({"error": "unauthorized", "message": "Invalid or expired token"}), 401
        g.auth_user = user
        return view(*args, **kwargs)

    return wrapped


app = Flask(__name__)


@app.get("/protected")
@require_auth
def protected():
    return jsonify({"message": "Hello authenticated user", "user": g.auth_user})


if __name__ == "__main__":
    app.run(port=5000)
