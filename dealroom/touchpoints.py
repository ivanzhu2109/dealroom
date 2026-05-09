from __future__ import annotations

from datetime import datetime, timedelta, timezone
import sqlite3

from . import audit, notifications
from .app_state import DemoState


ALLOWED_STATUSES = {"queued", "in_progress", "done", "blocked"}


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def list_for_deal(conn: sqlite3.Connection, deal_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM touchpoints WHERE deal_id = ? ORDER BY due_date ASC",
        (deal_id,),
    ).fetchall()
    return [dict(row) for row in rows]


def consume_request_id(state: DemoState, request_id: str | None) -> bool:
    if not request_id:
        return True
    now = _now().timestamp()
    with state.request_lock:
        cutoff = now - 60
        stale = [key for key, stamp in state.recent_request_ids.items() if stamp < cutoff]
        for key in stale:
            state.recent_request_ids.pop(key, None)
        if request_id in state.recent_request_ids:
            return False
        state.recent_request_ids[request_id] = now
        return True


def update_status(
    conn: sqlite3.Connection,
    state: DemoState,
    touchpoint_id: str,
    status: str,
    submitted_version: int,
    actor_user: str,
    request_id: str | None = None,
) -> tuple[dict | None, str | None]:
    if status not in ALLOWED_STATUSES:
        return None, "invalid_status"
    if not consume_request_id(state, request_id):
        return None, "duplicate_request"
    row = conn.execute("SELECT * FROM touchpoints WHERE id = ?", (touchpoint_id,)).fetchone()
    if not row:
        return None, "not_found"
    current = dict(row)
    if int(current["version"]) != int(submitted_version):
        return None, "stale_version"
    next_version = int(current["version"]) + 1
    conn.execute(
        "UPDATE touchpoints SET status = ?, version = ? WHERE id = ?",
        (status, next_version, touchpoint_id),
    )
    if status == "done":
        conn.execute(
            "UPDATE deals SET last_touchpoint_at = ? WHERE id = ?",
            (_iso(_now()), current["deal_id"]),
        )
    conn.commit()
    updated = dict(conn.execute("SELECT * FROM touchpoints WHERE id = ?", (touchpoint_id,)).fetchone())
    audit.record_event(
        conn,
        actor_user,
        "touchpoint.status.changed",
        "touchpoint",
        touchpoint_id,
        {"status": status, "version": submitted_version, "next_version": next_version},
    )
    if status == "done":
        notifications.create(
            conn,
            actor_user,
            "touchpoint",
            "Touchpoint completed",
            f"{current['title']} moved to done.",
            "touchpoint",
            touchpoint_id,
        )
    return updated, None
