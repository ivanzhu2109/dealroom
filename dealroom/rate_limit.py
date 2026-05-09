from __future__ import annotations

from datetime import datetime, timezone

from .app_state import DemoState


def _now() -> float:
    return datetime.now(timezone.utc).timestamp()


def check_rate_limit(state: DemoState, identity: str) -> tuple[bool, int]:
    now = _now()
    with state.rate_lock:
        hits = state.rate_limit_hits.setdefault(identity, [])
        cutoff = now - state.config.rate_limit_window_seconds
        hits[:] = [stamp for stamp in hits if stamp >= cutoff]
        if len(hits) >= state.config.rate_limit_max_requests:
            oldest = min(hits)
            retry_after = int(max(1, state.config.rate_limit_window_seconds - (now - oldest)))
            return False, retry_after
        hits.append(now)
    return True, 0

