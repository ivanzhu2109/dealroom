from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from threading import Event, Lock
import os
from typing import Any


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class AppConfig:
    data_dir: Path
    db_path: Path
    jwt_secret: str
    rate_limit_window_seconds: int = 60
    rate_limit_max_requests: int = 60
    auth_lockout_attempts: int = 5
    auth_lockout_minutes: int = 15
    session_hours: int = 8
    risk_job_seconds: int = 900
    import_row_limit: int = 1000


@dataclass
class DemoState:
    config: AppConfig
    rate_limit_hits: dict[str, list[float]] = field(default_factory=dict)
    recent_request_ids: dict[str, float] = field(default_factory=dict)
    metrics: list[dict[str, Any]] = field(default_factory=list)
    rate_lock: Lock = field(default_factory=Lock, repr=False)
    request_lock: Lock = field(default_factory=Lock, repr=False)
    metrics_lock: Lock = field(default_factory=Lock, repr=False)
    stop_event: Event = field(default_factory=Event, repr=False)


def build_state() -> DemoState:
    base_dir = Path(os.getenv("DEALROOM_DATA_DIR", "data"))
    db_path = Path(os.getenv("DEALROOM_DB_PATH", str(base_dir / "dealroom.sqlite3")))
    secret = os.getenv("DEALROOM_JWT_SECRET", "dealroom-local-dev-secret")
    config = AppConfig(data_dir=base_dir, db_path=db_path, jwt_secret=secret)
    return DemoState(config=config)

