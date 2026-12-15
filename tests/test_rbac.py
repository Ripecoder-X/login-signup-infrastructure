"""Role-based access control tests."""

import pytest


def test_role_and_permission_crud(client, app_id, auth_headers):
    headers, _, _ = auth_headers

    resp = client.post(
        "/api/v1/permissions",
        json={"name": "documents.write", "resource": "documents", "action": "write"},
        headers=headers,
    )
    assert resp.status_code == 201
    perm = resp.get_json()
    assert perm["name"] == "documents.write"

    resp = client.get("/api/v1/permissions", headers=headers)
    assert resp.status_code == 200
    assert any(p["name"] == "documents.write" for p in resp.get_json())

    resp = client.post(
        "/api/v1/roles",
        json={"name": "editor", "description": "Can edit documents"},
        headers=headers,
    )
    assert resp.status_code == 201
    role = resp.get_json()
    assert role["name"] == "editor"

    resp = client.get("/api/v1/roles", headers=headers)
    assert resp.status_code == 200
    assert any(r["name"] == "editor" for r in resp.get_json())


def test_assign_role_and_check_permission(client, app_id, auth_headers, app):
    headers, user_id, _ = auth_headers
    with app.app_context():
        ps = app.permission_service
        perm = ps.create_permission(app_id, "reports.read", resource="reports", action="read")
        role = ps.create_role(app_id, "viewer", "Read reports")
        ps.grant_permission_to_role(app_id, role["id"], perm["id"])
        ps.assign_role(app_id, user_id, role["id"])

        assert ps.user_has_permission(app_id, user_id, "reports.read") is True
        assert ps.user_has_permission(app_id, user_id, "reports.write") is False
        assert "reports.read" in ps.user_permissions(app_id, user_id)

    resp = client.post(
        f"/api/v1/roles/{user_id}/assign-role",
        json={"role_id": role["id"]},
        headers=headers,
    )
    assert resp.status_code == 200

    resp = client.get("/api/v1/permissions/me", headers=headers)
    assert resp.status_code == 200
    assert "reports.read" in resp.get_json()["permissions"]
