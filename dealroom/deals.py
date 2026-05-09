from __future__ import annotations

import sqlite3

STAGE_ORDER = [
    "Prospecting",
    "Discovery",
    "Proposal",
    "Negotiation",
    "Closed Won",
    "Closed Lost",
]


def stage_index(stage: str) -> int:
    try:
        return STAGE_ORDER.index(stage)
    except ValueError:
        return 0


def list_deals(conn: sqlite3.Connection, owner_username: str | None = None) -> list[dict]:
    sql = "SELECT * FROM deals"
    params: list[object] = []
    if owner_username:
        sql += " WHERE owner_username = ?"
        params.append(owner_username)
    sql += " ORDER BY value DESC"
    rows = conn.execute(sql, params).fetchall()
    return [dict(row) for row in rows]


def get_deal(conn: sqlite3.Connection, deal_id: str) -> dict | None:
    row = conn.execute("SELECT * FROM deals WHERE id = ?", (deal_id,)).fetchone()
    return dict(row) if row else None


def update_stage(conn: sqlite3.Connection, deal_id: str, stage: str) -> dict | None:
    row = conn.execute("SELECT * FROM deals WHERE id = ?", (deal_id,)).fetchone()
    if not row:
        return None
    conn.execute("UPDATE deals SET stage = ? WHERE id = ?", (stage, deal_id))
    conn.commit()
    updated = conn.execute("SELECT * FROM deals WHERE id = ?", (deal_id,)).fetchone()
    return dict(updated) if updated else None

