from __future__ import annotations

from statistics import mean
import time

from .app_state import DemoState


def record(state: DemoState, route: str, status_code: int, seconds: float) -> None:
    with state.metrics_lock:
        state.metrics.append({"route": route, "status_code": status_code, "seconds": seconds, "ts": time.time()})
        if len(state.metrics) > 1000:
            state.metrics[:] = state.metrics[-1000:]


def snapshot(state: DemoState) -> dict:
    with state.metrics_lock:
        observations = list(state.metrics)
    if not observations:
        return {"total_requests": 0, "error_rate": 0.0, "average_latency_ms": 0.0, "p95_latency_ms": 0.0}
    latencies = sorted(item["seconds"] * 1000 for item in observations)
    p95_index = max(0, int(round(len(latencies) * 0.95)) - 1)
    errors = [item for item in observations if int(item["status_code"]) >= 400]
    return {
        "total_requests": len(observations),
        "error_rate": round(len(errors) / len(observations), 4),
        "average_latency_ms": round(mean(latencies), 2),
        "p95_latency_ms": round(latencies[p95_index], 2),
        "recent_routes": observations[-10:],
    }

