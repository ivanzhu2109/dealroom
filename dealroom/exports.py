from __future__ import annotations

import csv
from io import StringIO
import sqlite3


def deals_csv(conn: sqlite3.Connection, owner_username: str | None = None) -> str:
    sql = "SELECT id, name, account_name, owner_username, stage, value, confidence, risk_severity, close_date FROM deals"
    params: list[object] = []
    if owner_username:
        sql += " WHERE owner_username = ?"
        params.append(owner_username)
    sql += " ORDER BY value DESC"
    rows = conn.execute(sql, params).fetchall()
    buffer = StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["id", "name", "account_name", "owner_username", "stage", "value", "confidence", "risk_severity", "close_date"])
    for row in rows:
        writer.writerow([row["id"], row["name"], row["account_name"], row["owner_username"], row["stage"], row["value"], row["confidence"], row["risk_severity"], row["close_date"]])
    return buffer.getvalue()

