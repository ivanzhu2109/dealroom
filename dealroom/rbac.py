from __future__ import annotations

ROLE_PERMISSIONS = {
    "admin": {
        "menu:admin",
        "menu:metrics",
        "menu:webhooks",
        "api:audit:read",
        "api:metrics:read",
        "api:webhooks:write",
        "api:import:write",
        "api:export:write",
        "api:deal:write",
    },
    "manager": {
        "menu:dashboard",
        "menu:deals",
        "menu:notifications",
        "api:dashboard:read",
        "api:deal:read",
        "api:touchpoint:write",
    },
    "ae": {
        "menu:dashboard",
        "menu:deals",
        "menu:notifications",
        "api:dashboard:read",
        "api:deal:read",
        "api:touchpoint:write",
        "api:export:write",
    },
}


ROLE_MENUS = {
    "admin": ["Dashboard", "Deals", "Notifications", "Metrics", "Webhooks", "Audit"],
    "manager": ["Dashboard", "Deals", "Notifications"],
    "ae": ["Dashboard", "Deals", "Notifications"],
}


def permissions_for(role: str) -> list[str]:
    return sorted(ROLE_PERMISSIONS.get(role, set()))


def can_access(role: str, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, set())


def menu_for(role: str) -> list[str]:
    return ROLE_MENUS.get(role, ["Dashboard"])

