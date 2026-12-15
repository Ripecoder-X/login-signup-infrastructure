"""Python client for the auth infrastructure.

Framework-agnostic: depends only on the standard library + `requests`.
"""

from typing import Any, Dict, Optional

import requests


class AuthClient:
    def __init__(self, base_url: str, app_id: Optional[str] = None, timeout: int = 10):
        self.base_url = base_url.rstrip("/")
        self.app_id = app_id
        self.timeout = timeout
        self.access_token: Optional[str] = None
        self.refresh_token: Optional[str] = None
        self.session = requests.Session()

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers = {"Content-Type": "application/json", **(extra or {})}
        if self.app_id:
            headers["X-App-Id"] = self.app_id
        if self.access_token:
            headers["Authorization"] = f"Bearer {self.access_token}"
        return headers

    def _request(self, method: str, path: str, json: Optional[dict] = None) -> Any:
        headers = self._headers()
        resp = self.session.request(
            method, f"{self.base_url}{path}", headers=headers, json=json, timeout=self.timeout
        )
        try:
            data = resp.json()
        except ValueError:
            data = None
        if not resp.ok:
            msg = (data or {}).get("message", f"Request failed {resp.status_code}")
            raise AuthError(msg, status=resp.status_code, data=data)
        return data


class AuthError(Exception):
    def __init__(self, message: str, status: int = 0, data: Any = None):
        super().__init__(message)
        self.status = status
        self.data = data


# Convenience methods mirroring the JS client...
def _bind(client: AuthClient):
    client.register = lambda email, password: client._request(
        "POST", "/api/v1/auth/register", {"email": email, "password": password}
    )
    client.login = lambda email, password: client._do_login(email, password)
    client._do_login = lambda email, password: client._set_tokens(
        client._request("POST", "/api/v1/auth/login", {"email": email, "password": password})
    )
    client._set_tokens = lambda data: (
        setattr(client, "access_token", data["tokens"]["access_token"]),
        setattr(client, "refresh_token", data["tokens"]["refresh_token"]),
        data,
    )[2]
    client.logout = lambda: client._request("DELETE", "/api/v1/sessions")
    client.refresh = lambda: client._set_tokens(
        client._request("POST", "/api/v1/auth/refresh", {"refresh_token": client.refresh_token})
    )
    client.get_me = lambda: client._request("GET", "/api/v1/users/me")
    client.forgot_password = lambda email: client._request(
        "POST", "/api/v1/auth/forgot-password", {"email": email}
    )
    client.reset_password = lambda token, password: client._request(
        "POST", "/api/v1/auth/reset-password", {"token": token, "password": password}
    )
    client.verify_email = lambda token: client._request(
        "POST", "/api/v1/auth/verify-email", {"token": token}
    )
    client.list_sessions = lambda: client._request("GET", "/api/v1/sessions")
    client.revoke_session = lambda session_id: client._request(
        "DELETE", f"/api/v1/sessions/{session_id}"
    )
    return client


def create_client(base_url: str, app_id: Optional[str] = None) -> AuthClient:
    return _bind(AuthClient(base_url, app_id))


# Usage example:
# client = create_client("http://localhost:8000", app_id="my-client-id")
# client.login("alice@example.com", "password123456")
# print(client.get_me())
