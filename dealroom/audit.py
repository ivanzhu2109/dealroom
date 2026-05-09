from __future__ import annotations

from datetime import datetime, timezone
import json
import uuid
import sqlite3


def _iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def record_event(conn: sqlite3.Connection, actor_user: str, action: str, entity_type: str, entity_id: str, details: dict | str) -> None:
    detail_text = details if isinstance(details, str) else json.dumps(details, sort_keys=True)
    conn.execute(
        """
        INSERT INTO audit_events
        (id, actor_user, action, entity_type, entity_id, details, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (f"au_{uuid.uuid4().hex}", actor_user, action, entity_type, entity_id, detail_text, _iso()),
    )
    conn.commit()


def list_events(conn: sqlite3.Connection, actor_user: str | None = None, entity_type: str | None = None, limit: int = 100) -> list[dict]:
    sql = "SELECT * FROM audit_events"
    clauses: list[str] = []
    params: list[object] = []
    if actor_user:
        clauses.append("actor_user = ?")
        params.append(actor_user)
    if entity_type:
        clauses.append("entity_type = ?")
        params.append(entity_type)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    rows = conn.execute(sql, params).fetchall()
    return [dict(row) for row in rows]

