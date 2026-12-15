"""Role-based access control business logic."""

from typing import List, Optional

from app.core.config import Settings
from app.core.exceptions import NotFoundError
from app.providers.base import RBACProvider, RoleRecord


class PermissionService:
    def __init__(self, settings: Settings, rbac_provider: RBACProvider):
        self._settings = settings
        self._rbac = rbac_provider

    def create_role(self, app_id: str, name: str, description: Optional[str] = None) -> dict:
        role = self._rbac.create_role(app_id=app_id, name=name, description=description)
        return self._role_summary(role)

    def get_role(self, app_id: str, role_id: str) -> dict:
        role = self._rbac.get_role(app_id, role_id)
        if not role:
            raise NotFoundError("Role not found")
        return self._role_summary(role)

    def get_role_by_name(self, app_id: str, name: str) -> Optional[dict]:
        role = self._rbac.get_role_by_name(app_id, name)
        return self._role_summary(role) if role else None

    def list_roles(self, app_id: str) -> List[dict]:
        return [self._role_summary(r) for r in self._rbac.list_roles(app_id)]

    def assign_role(self, app_id: str, user_id: str, role_id: str) -> bool:
        return self._rbac.assign_role(app_id, user_id, role_id)

    def remove_role(self, app_id: str, user_id: str, role_id: str) -> bool:
        return self._rbac.remove_role(app_id, user_id, role_id)

    def get_user_roles(self, app_id: str, user_id: str) -> List[dict]:
        return [self._role_summary(r) for r in self._rbac.get_user_roles(app_id, user_id)]

    def create_permission(self, app_id: str, name: str, resource: Optional[str] = None,
                          action: Optional[str] = None, description: Optional[str] = None) -> dict:
        perm = self._rbac.create_permission(app_id, name, resource, action, description)
        return self._permission_summary(perm)

    def list_permissions(self, app_id: str) -> List[dict]:
        return [self._permission_summary(p) for p in self._rbac.list_permissions(app_id)]

    def grant_permission_to_role(self, app_id: str, role_id: str, permission_id: str) -> bool:
        return self._rbac.grant_permission_to_role(app_id, role_id, permission_id)

    def user_has_permission(self, app_id: str, user_id: str, permission_name: str) -> bool:
        return self._rbac.user_has_permission(app_id, user_id, permission_name)

    def user_permissions(self, app_id: str, user_id: str) -> List[str]:
        return self._rbac.user_permissions(app_id, user_id)

    @staticmethod
    def _role_summary(role: RoleRecord) -> dict:
        return {"id": role.id, "name": role.name, "description": role.description}

    @staticmethod
    def _permission_summary(p) -> dict:
        return {"id": p.id, "name": p.name, "resource": p.resource, "action": p.action,
                "description": p.description}
