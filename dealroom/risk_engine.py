from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import sqlite3

from . import audit, notifications, stakeholders, deals


SEVERITY_ORDER = ["Low", "Medium", "High", "Critical"]
SEVERITY_SCORE = {name: index for index, name in enumerate(SEVERITY_ORDER)}


def severity_rank(severity: str) -> int:
    return SEVERITY_SCORE.get(severity, 0)


def _parse(dt: str | None) -> datetime | None:
    if not dt:
        return None
    return datetime.fromisoformat(dt)


def evaluate_deal(conn: sqlite3.Connection, deal: dict) -> tuple[str, list[str]]:
    reasons: list[str] = []
    severity = "Low"
    now = datetime.now(timezone.utc)
    last_touchpoint = _parse(deal.get("last_touchpoint_at"))
    if not last_touchpoint or (now - last_touchpoint).days >= 14:
        reasons.append("no_touchpoint_14_days")
        severity = "High"

    stakeholder_rows = conn.execute(
        "SELECT * FROM stakeholders WHERE deal_id = ?",
        (deal["id"],),
    ).fetchall()
    dm_sentiments = [int(row["sentiment"]) for row in stakeholder_rows if row["role"] == "Decision Maker"]
    if any(sentiment <= -2 for sentiment in dm_sentiments):
        reasons.append("decision_maker_sentiment_low")
        severity = "High" if severity_rank(severity) < severity_rank("High") else severity

    confidence_drop = int(deal["confidence_previous"]) - int(deal["confidence"])
    if confidence_drop >= 20:
        reasons.append("confidence_drop_20")
        severity = "High" if severity_rank(severity) < severity_rank("High") else severity

    close_date = _parse(deal["close_date"])
    if close_date and (close_date - now).days <= 30 and deals.stage_index(deal["stage"]) <= deals.stage_index("Discovery"):
        reasons.append("close_date_30_days_early_stage")
        severity = "High" if severity_rank(severity) < severity_rank("High") else severity

    if len(reasons) >= 3:
        severity = "Critical"
    elif len(reasons) == 2 and severity != "Critical":
        severity = "High"
    return severity, reasons


def run_scan(conn: sqlite3.Connection) -> dict:
    rows = conn.execute("SELECT * FROM deals").fetchall()
    changed = 0
    flagged: list[dict] = []
    for row in rows:
        deal = dict(row)
        severity, reasons = evaluate_deal(conn, deal)
        if severity != deal["risk_severity"]:
            conn.execute("UPDATE deals SET risk_severity = ? WHERE id = ?", (severity, deal["id"]))
            changed += 1
        if severity != "Low":
            flagged.append({"deal_id": deal["id"], "severity": severity, "reasons": reasons})
            audit.record_event(
                conn,
                "system",
                "risk.flagged",
                "deal",
                deal["id"],
                {"severity": severity, "reasons": reasons},
            )
            notifications.create(
                conn,
                "admin",
                "risk",
                f"{deal['name']} flagged as {severity}",
                ", ".join(reasons),
                "deal",
                deal["id"],
            )
    conn.commit()
    return {"updated_deals": changed, "flagged": flagged}
