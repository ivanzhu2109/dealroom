from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime, timezone

from . import audit


def _iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def list_for_user(conn: sqlite3.Connection, user_id: str, unread_only: bool = False) -> list[dict]:
    sql = "SELECT * FROM notifications WHERE user_id = ?"
    params: list[object] = [user_id]
    if unread_only:
        sql += " AND read = 0"
    sql += " ORDER BY created_at DESC"
    rows = conn.execute(sql, params).fetchall()
    return [dict(row) for row in rows]


def mark_read(conn: sqlite3.Connection, notification_id: str, actor_user: str) -> dict | None:
    row = conn.execute("SELECT * FROM notifications WHERE id = ?", (notification_id,)).fetchone()
    if not row:
        return None
    conn.execute("UPDATE notifications SET read = 1 WHERE id = ?", (notification_id,))
    conn.commit()
    audit.record_event(conn, actor_user, "notification.read", "notification", notification_id, {"kind": row["kind"]})
    return dict(row)


def create(conn: sqlite3.Connection, user_id: str, kind: str, title: str, body: str, entity_type: str | None = None, entity_id: str | None = None) -> None:
    conn.execute(
        """
        INSERT INTO notifications
        (id, user_id, kind, title, body, read, created_at, related_entity_type, related_entity_id)
        VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)
        """,
        (f"nt_{uuid.uuid4().hex}", user_id, kind, title, body, _iso(), entity_type, entity_id),
    )
    conn.commit()

