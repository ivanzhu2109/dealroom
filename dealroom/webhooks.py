from __future__ import annotations

from datetime import datetime, timezone
import sqlite3
import uuid

from . import audit


def _iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def list_webhooks(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute("SELECT * FROM webhooks ORDER BY created_at DESC").fetchall()
    return [dict(row) for row in rows]


def register_webhook(conn: sqlite3.Connection, actor_user: str, service_name: str, endpoint: str, scope: str, secret: str) -> dict:
    row_id = f"wh_{uuid.uuid4().hex}"
    payload = (row_id, service_name, endpoint, scope, 1, secret, _iso())
    conn.execute(
        """
        INSERT INTO webhooks (id, service_name, endpoint, scope, active, secret, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        payload,
    )
    conn.commit()
    audit.record_event(
        conn,
        actor_user,
        "webhook.registered",
        "webhook",
        row_id,
        {"service_name": service_name, "scope": scope},
    )
    return {
        "id": row_id,
        "service_name": service_name,
        "endpoint": endpoint,
        "scope": scope,
        "active": True,
    }


def emit_stage_change(conn: sqlite3.Connection, actor_user: str, deal_id: str, old_stage: str, new_stage: str) -> None:
    audit.record_event(
        conn,
        actor_user,
        "deal.stage.changed",
        "deal",
        deal_id,
        {"old_stage": old_stage, "new_stage": new_stage},
    )

