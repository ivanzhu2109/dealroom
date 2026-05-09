from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import sqlite3
from pathlib import Path
from typing import Iterable, Iterator

from werkzeug.security import generate_password_hash

from .app_state import DemoState


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def _days_ago(days: int) -> str:
    return _iso(datetime.now(timezone.utc) - timedelta(days=days))


def _days_from_now(days: int) -> str:
    return _iso(datetime.now(timezone.utc) + timedelta(days=days))


def _hash_password(password: str) -> str:
    return generate_password_hash(password)


SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    team_name TEXT NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    quiet_hours_start TEXT NOT NULL DEFAULT '22:00',
    quiet_hours_end TEXT NOT NULL DEFAULT '07:00'
);

CREATE TABLE IF NOT EXISTS deals (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    account_name TEXT NOT NULL,
    owner_username TEXT NOT NULL,
    stage TEXT NOT NULL,
    value REAL NOT NULL,
    confidence INTEGER NOT NULL,
    confidence_previous INTEGER NOT NULL,
    close_date TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_touchpoint_at TEXT,
    risk_severity TEXT NOT NULL DEFAULT 'Low'
);

CREATE TABLE IF NOT EXISTS stakeholders (
    id TEXT PRIMARY KEY,
    deal_id TEXT NOT NULL REFERENCES deals(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    title TEXT NOT NULL,
    role TEXT NOT NULL,
    sentiment INTEGER NOT NULL,
    node_type TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS touchpoints (
    id TEXT PRIMARY KEY,
    deal_id TEXT NOT NULL REFERENCES deals(id) ON DELETE CASCADE,
    stakeholder_id TEXT,
    title TEXT NOT NULL,
    step_type TEXT NOT NULL,
    status TEXT NOT NULL,
    due_date TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    related_entity_type TEXT,
    related_entity_id TEXT
);

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    actor_user TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    details TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhooks (
    id TEXT PRIMARY KEY,
    service_name TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    scope TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    secret TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS contacts (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    account_name TEXT NOT NULL,
    role TEXT NOT NULL,
    imported_at TEXT NOT NULL
);
"""


def connect(state: DemoState) -> sqlite3.Connection:
    state.config.data_dir.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(state.config.db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db(state: DemoState) -> None:
    with connect(state) as conn:
        conn.executescript(SCHEMA)
        seed_db(conn)


def seed_db(conn: sqlite3.Connection) -> None:
    now = datetime.now(timezone.utc)
    users = [
        ("user_admin", "admin", _hash_password("admin123"), "admin", "Operations"),
        ("user_manager", "manager", _hash_password("manager123"), "manager", "Enterprise"),
        ("user_ae", "ae", _hash_password("ae123"), "ae", "Enterprise"),
    ]
    conn.executemany(
        """
        INSERT OR IGNORE INTO users
        (id, username, password_hash, role, team_name)
        VALUES (?, ?, ?, ?, ?)
        """,
        users,
    )

    deals = [
        (
            "deal_atlas",
            "Atlas Cloud Renewal",
            "Atlas Systems",
            "ae",
            "Negotiation",
            920000.0,
            74,
            88,
            _days_from_now(18),
            _days_ago(104),
            _days_ago(19),
            "High",
        ),
        (
            "deal_orion",
            "Orion Expansion",
            "Orion Labs",
            "ae",
            "Discovery",
            310000.0,
            61,
            79,
            _days_from_now(42),
            _days_ago(46),
            _days_ago(4),
            "Low",
        ),
        (
            "deal_northwind",
            "Northwind Cross-Sell",
            "Northwind Traders",
            "manager",
            "Closed Won",
            180000.0,
            94,
            90,
            _days_ago(11),
            _days_ago(82),
            _days_ago(11),
            "Low",
        ),
        (
            "deal_helix",
            "Helix Rescue",
            "Helix Health",
            "ae",
            "Proposal",
            2050000.0,
            48,
            72,
            _days_from_now(24),
            _days_ago(61),
            _days_ago(16),
            "Critical",
        ),
    ]
    conn.executemany(
        """
        INSERT OR IGNORE INTO deals
        (id, name, account_name, owner_username, stage, value, confidence,
         confidence_previous, close_date, created_at, last_touchpoint_at, risk_severity)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        deals,
    )

    stakeholders = [
        ("st_1", "deal_atlas", "Maya Chen", "VP Operations", "Decision Maker", -1, "person"),
        ("st_2", "deal_atlas", "Ibrahim Hassan", "IT Director", "Champion", 3, "person"),
        ("st_3", "deal_helix", "Jordan Lee", "Procurement Lead", "Blocker", -4, "person"),
        ("st_4", "deal_orion", "Sofia Patel", "Finance Director", "Influencer", 1, "person"),
        ("st_5", "deal_orion", "Ravi Kumar", "Engineering Manager", "Decision Maker", -3, "person"),
        ("st_6", "deal_northwind", "Emily Stone", "Operations Director", "Champion", 4, "person"),
    ]
    conn.executemany(
        """
        INSERT OR IGNORE INTO stakeholders
        (id, deal_id, name, title, role, sentiment, node_type)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        stakeholders,
    )

    touchpoints = [
        ("tp_1", "deal_atlas", "st_2", "Send case study", "email", "done", _days_ago(20), 1),
        ("tp_2", "deal_atlas", "st_1", "Schedule demo", "meeting", "queued", _days_from_now(3), 1),
        ("tp_3", "deal_helix", "st_3", "Follow up on redlines", "call", "queued", _days_from_now(1), 1),
        ("tp_4", "deal_orion", "st_5", "Share ROI model", "email", "done", _days_ago(5), 1),
        ("tp_5", "deal_northwind", "st_6", "Confirm rollout plan", "meeting", "done", _days_ago(9), 1),
    ]
    conn.executemany(
        """
        INSERT OR IGNORE INTO touchpoints
        (id, deal_id, stakeholder_id, title, step_type, status, due_date, version)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        touchpoints,
    )

    notifications = [
        ("nt_1", "ae", "risk", "Atlas deal is at risk", "No logged touchpoint for 19 days.", 0, _days_ago(1), "deal", "deal_atlas"),
        ("nt_2", "ae", "mention", "@mention in Helix notes", "Jordan replied in the thread.", 0, _days_ago(2), "deal", "deal_helix"),
        ("nt_3", "manager", "summary", "Team pipeline ready", "Weekly rollup generated.", 1, _days_ago(1), "dashboard", "team"),
        ("nt_4", "admin", "ops", "SQLite usage within threshold", "No storage alert active.", 1, _days_ago(1), "system", "storage"),
    ]
    conn.executemany(
        """
        INSERT OR IGNORE INTO notifications
        (id, user_id, kind, title, body, read, created_at, related_entity_type, related_entity_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        notifications,
    )

    audit_events = [
        ("au_1", "system", "seed.complete", "system", "bootstrap", "Seed data created for demo login and dashboards.", _iso(now)),
    ]
    conn.executemany(
        """
        INSERT OR IGNORE INTO audit_events
        (id, actor_user, action, entity_type, entity_id, details, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        audit_events,
    )

    webhooks = [
        ("wh_1", "erp-sync", "http://127.0.0.1:9090/webhooks/deal-stage", "deal.stage_change", 1, "demo-secret-1", _days_ago(8)),
        ("wh_2", "finance-listener", "http://127.0.0.1:9091/webhooks/billing", "deal.closed_won", 1, "demo-secret-2", _days_ago(3)),
    ]
    conn.executemany(
        """
        INSERT OR IGNORE INTO webhooks
        (id, service_name, endpoint, scope, active, secret, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        webhooks,
    )


def fetch_all(conn: sqlite3.Connection, sql: str, params: Iterable[object] = ()) -> list[dict]:
    rows = conn.execute(sql, tuple(params)).fetchall()
    return [dict(row) for row in rows]


def fetch_one(conn: sqlite3.Connection, sql: str, params: Iterable[object] = ()) -> dict | None:
    row = conn.execute(sql, tuple(params)).fetchone()
    return dict(row) if row else None


def execute(conn: sqlite3.Connection, sql: str, params: Iterable[object] = ()) -> int:
    cur = conn.execute(sql, tuple(params))
    conn.commit()
    return cur.rowcount
