from __future__ import annotations

import sqlite3


def list_for_deal(conn: sqlite3.Connection, deal_id: str) -> dict:
    rows = conn.execute(
        "SELECT * FROM stakeholders WHERE deal_id = ? ORDER BY sentiment DESC, name ASC",
        (deal_id,),
    ).fetchall()
    nodes = [dict(row) for row in rows]
    edges: list[dict] = []
    if len(nodes) > 1:
        primary = nodes[0]
        for node in nodes[1:]:
            edges.append(
                {
                    "from": node["name"],
                    "to": primary["name"],
                    "label": "reports to",
                }
            )
    if len(nodes) > 2:
        edges.append({"from": nodes[1]["name"], "to": nodes[2]["name"], "label": "influences"})
    return {"deal_id": deal_id, "nodes": nodes, "edges": edges}

