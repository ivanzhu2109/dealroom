from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import sqlite3
from typing import Any

import jwt
from werkzeug.security import check_password_hash, generate_password_hash

from . import audit
from .app_state import DemoState


@dataclass
class LoginResult:
    ok: bool
    status: int
    payload: dict[str, Any]


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _serialize_user(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "team_name": row["team_name"],
        "quiet_hours": {
            "start": row["quiet_hours_start"],
            "end": row["quiet_hours_end"],
        },
    }


def issue_token(state: DemoState, user: dict[str, Any]) -> str:
    payload = {
        "sub": user["username"],
        "role": user["role"],
        "iat": int(_now().timestamp()),
        "exp": int((_now() + timedelta(hours=state.config.session_hours)).timestamp()),
    }
    return jwt.encode(payload, state.config.jwt_secret, algorithm="HS256")


def decode_token(state: DemoState, token: str) -> dict[str, Any] | None:
    try:
        return jwt.decode(token, state.config.jwt_secret, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


def get_user(conn: sqlite3.Connection, username: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return dict(row) if row else None


def _touch_login_state(conn: sqlite3.Connection, user_id: str, failed_attempts: int, locked_until: str | None) -> None:
    conn.execute(
        "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
        (failed_attempts, locked_until, user_id),
    )
    conn.commit()


def login(conn: sqlite3.Connection, state: DemoState, username: str, password: str, ip_address: str) -> LoginResult:
    user = get_user(conn, username)
    if not user:
        audit.record_event(conn, "unknown", "auth.login.failed", "user", username, {"ip": ip_address, "reason": "missing_user"})
        return LoginResult(False, 401, {"error": "invalid_credentials"})

    locked_until = user["locked_until"]
    now = _now()
    if locked_until and datetime.fromisoformat(locked_until) > now:
        audit.record_event(conn, username, "auth.login.locked", "user", username, {"ip": ip_address, "locked_until": locked_until})
        return LoginResult(False, 423, {"error": "account_locked", "locked_until": locked_until})

    if not check_password_hash(user["password_hash"], password):
        failed_attempts = int(user["failed_attempts"]) + 1
        locked_until_value = None
        if failed_attempts >= state.config.auth_lockout_attempts:
            locked_until_value = _iso(now + timedelta(minutes=state.config.auth_lockout_minutes))
            failed_attempts = state.config.auth_lockout_attempts
        _touch_login_state(conn, user["id"], failed_attempts, locked_until_value)
        audit.record_event(
            conn,
            username,
            "auth.login.failed",
            "user",
            username,
            {"ip": ip_address, "failed_attempts": failed_attempts, "locked_until": locked_until_value},
        )
        if locked_until_value:
            return LoginResult(False, 423, {"error": "account_locked", "locked_until": locked_until_value})
        return LoginResult(False, 401, {"error": "invalid_credentials"})

    _touch_login_state(conn, user["id"], 0, None)
    token = issue_token(state, user)
    audit.record_event(conn, username, "auth.login.success", "user", username, {"ip": ip_address, "role": user["role"]})
    return LoginResult(
        True,
        200,
        {
            "token": token,
            "token_type": "Bearer",
            "user": _serialize_user(user),
            "permissions": [],
        },
    )


def current_user(conn: sqlite3.Connection, state: DemoState, token: str | None) -> dict[str, Any] | None:
    if not token:
        return None
    claims = decode_token(state, token)
    if not claims:
        return None
    user = get_user(conn, claims["sub"])
    return _serialize_user(user) if user else None


def seed_password_hash(password: str) -> str:
    return generate_password_hash(password)

