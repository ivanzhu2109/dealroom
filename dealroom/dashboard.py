from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone, timedelta
import sqlite3

from . import deals, risk_engine


def _parse(dt: str | None) -> datetime | None:
    if not dt:
        return None
    return datetime.fromisoformat(dt)


def build_summary(conn: sqlite3.Connection, username: str, role: str) -> dict:
    visible_deals = deals.list_deals(conn, owner_username=username if role == "ae" else None)
    stage_totals = {stage: 0.0 for stage in deals.STAGE_ORDER}
    for deal in visible_deals:
        stage_totals.setdefault(deal["stage"], 0.0)
        stage_totals[deal["stage"]] += float(deal["value"])

    wins = 0
    losses = 0
    total_cycle_days = 0
    cycle_count = 0
    ninety_days_ago = datetime.now(timezone.utc) - timedelta(days=90)
    for deal in visible_deals:
        close_dt = _parse(deal["close_date"])
        created_dt = _parse(deal["created_at"])
        if close_dt and close_dt >= ninety_days_ago:
            if deal["stage"] == "Closed Won":
                wins += 1
            elif deal["stage"] == "Closed Lost":
                losses += 1
        if created_dt and close_dt and close_dt >= created_dt:
            total_cycle_days += (close_dt - created_dt).days
            cycle_count += 1

    at_risk = sorted(
        [deal for deal in visible_deals if deal["risk_severity"] in risk_engine.SEVERITY_ORDER[1:]],
        key=lambda item: (
            -risk_engine.severity_rank(item["risk_severity"]),
            deals.stage_index(item["stage"]),
            -float(item["confidence"]),
        ),
    )

    top_risks = [
        {
            "id": deal["id"],
            "name": deal["name"],
            "stage": deal["stage"],
            "risk_severity": deal["risk_severity"],
            "confidence": deal["confidence"],
            "value": deal["value"],
            "close_date": deal["close_date"],
        }
        for deal in at_risk[:5]
    ]
    average_cycle_days = round(total_cycle_days / cycle_count, 1) if cycle_count else 0
    ratio = {
        "wins": wins,
        "losses": losses,
        "ratio": round(wins / losses, 2) if losses else None,
    }
    return {
        "pipeline": {
            "stage_totals": stage_totals,
            "win_loss_90d": ratio,
            "average_cycle_days": average_cycle_days,
            "at_risk_deals": top_risks,
        },
        "visible_deal_count": len(visible_deals),
    }

