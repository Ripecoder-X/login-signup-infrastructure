"""Rate limiting via Flask-Limiter.

Limits are keyed by client IP to mitigate brute-force and credential
stuffing on authentication endpoints.
"""

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(key_func=get_remote_address, storage_uri="memory://")


def register_rate_limiting(app, settings) -> None:
    app.limiter = limiter
    limiter.init_app(app)
