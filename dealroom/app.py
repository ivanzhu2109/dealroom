from __future__ import annotations

import threading
import time
from pathlib import Path
from functools import wraps
from typing import Any

from flask import Flask, Response, g, jsonify, request, send_from_directory

from . import (
    app_state,
    auth,
    audit,
    dashboard,
    deals,
    exports,
    imports as import_module,
    metrics,
    notifications,
    rate_limit,
    rbac,
    risk_engine,
    stakeholders,
    storage,
    touchpoints,
    webhooks,
)


def _json_error(message: str, status: int = 400, **extra: Any) -> tuple[Response, int]:
    payload = {"ok": False, "error": message}
    payload.update(extra)
    return jsonify(payload), status


def _bearer_token() -> str | None:
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer "):
        return header.removeprefix("Bearer ").strip()
    return None


def require_user(permission: str | None = None):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            conn = storage.connect(g.state)
            try:
                token = _bearer_token()
                user = auth.current_user(conn, g.state, token)
                if not user:
                    return _json_error("unauthorized", 401)
                if permission and not rbac.can_access(user["role"], permission):
                    return _json_error("forbidden", 403)
                g.db_user = user
                g.conn = conn
                return view(*args, **kwargs)
            finally:
                if not hasattr(g, "conn"):
                    conn.close()
        return wrapped
    return decorator


def _route_identity() -> str:
    token = _bearer_token()
    if token:
        conn = storage.connect(g.state)
        try:
            user = auth.current_user(conn, g.state, token)
            if user:
                return user["username"]
        finally:
            conn.close()
    return request.remote_addr or "anonymous"


def _start_risk_thread(state: app_state.DemoState) -> threading.Thread:
    def worker() -> None:
        while not state.stop_event.is_set():
            conn = storage.connect(state)
            try:
                risk_engine.run_scan(conn)
            finally:
                conn.close()
            state.stop_event.wait(state.config.risk_job_seconds)

    thread = threading.Thread(target=worker, daemon=True, name="risk-engine")
    thread.start()
    return thread


def create_app() -> Flask:
    state = app_state.build_state()
    storage.init_db(state)
    app = Flask(
        __name__,
        static_folder=str(Path(__file__).resolve().parent.parent / "static"),
        static_url_path="/static",
    )
    app.config["STATE"] = state

    _start_risk_thread(state)

    @app.before_request
    def before_request() -> Response | None:
        g.state = state
        g.started_at = time.perf_counter()
        if request.path.startswith("/api/"):
            allowed, retry_after = rate_limit.check_rate_limit(state, _route_identity())
            if not allowed:
                return _json_error("rate_limited", 429, retry_after=retry_after)
        return None

    @app.after_request
    def after_request(response: Response) -> Response:
        metrics.record(state, request.path, response.status_code, time.perf_counter() - g.started_at)
        return response

    @app.teardown_request
    def teardown_request(_: BaseException | None) -> None:
        conn = getattr(g, "conn", None)
        if conn is not None:
            conn.close()
            g.conn = None

    @app.get("/")
    def index() -> Response:
        return send_from_directory(app.static_folder, "index.html")

    @app.post("/api/login")
    def login_route() -> Response:
        conn = storage.connect(state)
        try:
            data = request.get_json(silent=True) or {}
            username = str(data.get("username", "")).strip()
            password = str(data.get("password", ""))
            result = auth.login(conn, state, username, password, request.remote_addr or "127.0.0.1")
            payload = dict(result.payload)
            if result.ok:
                payload["permissions"] = rbac.permissions_for(payload["user"]["role"])
            return jsonify({"ok": result.ok, **payload}), result.status
        finally:
            conn.close()

    @app.get("/api/me")
    @require_user()
    def me() -> Response:
        return jsonify({"ok": True, "user": g.db_user, "permissions": rbac.permissions_for(g.db_user["role"]), "menus": rbac.menu_for(g.db_user["role"])})

    @app.get("/api/dashboard")
    @require_user("api:dashboard:read")
    def dashboard_route() -> Response:
        summary = dashboard.build_summary(g.conn, g.db_user["username"], g.db_user["role"])
        return jsonify({"ok": True, "dashboard": summary})

    @app.get("/api/deals")
    @require_user("api:deal:read")
    def deals_route() -> Response:
        owner = g.db_user["username"] if g.db_user["role"] == "ae" else None
        rows = deals.list_deals(g.conn, owner_username=owner)
        return jsonify({"ok": True, "deals": rows})

    @app.get("/api/deals/<deal_id>/stakeholders")
    @require_user("api:deal:read")
    def deal_stakeholders_route(deal_id: str) -> Response:
        return jsonify({"ok": True, "graph": stakeholders.list_for_deal(g.conn, deal_id)})

    @app.get("/api/deals/<deal_id>/touchpoints")
    @require_user("api:deal:read")
    def deal_touchpoints_route(deal_id: str) -> Response:
        return jsonify({"ok": True, "touchpoints": touchpoints.list_for_deal(g.conn, deal_id)})

    @app.patch("/api/touchpoints/<touchpoint_id>")
    @require_user("api:touchpoint:write")
    def update_touchpoint_route(touchpoint_id: str) -> Response:
        data = request.get_json(silent=True) or {}
        raw_request_id = data.get("request_id")
        updated, error = touchpoints.update_status(
            g.conn,
            state,
            touchpoint_id,
            str(data.get("status", "")),
            int(data.get("version", 1)),
            g.db_user["username"],
            request_id=str(raw_request_id) if raw_request_id is not None else None,
        )
        if error == "duplicate_request":
            return _json_error(error, 409)
        if error == "stale_version":
            return _json_error(error, 409)
        if error == "invalid_status":
            return _json_error(error, 400)
        if error == "not_found":
            return _json_error(error, 404)
        return jsonify({"ok": True, "touchpoint": updated})

    @app.get("/api/notifications")
    @require_user("menu:notifications")
    def notifications_route() -> Response:
        unread_only = request.args.get("unread_only", "false").lower() == "true"
        return jsonify({"ok": True, "notifications": notifications.list_for_user(g.conn, g.db_user["username"], unread_only=unread_only)})

    @app.post("/api/notifications/<notification_id>/read")
    @require_user("menu:notifications")
    def mark_notification_route(notification_id: str) -> Response:
        row = notifications.mark_read(g.conn, notification_id, g.db_user["username"])
        if not row:
            return _json_error("not_found", 404)
        return jsonify({"ok": True, "notification": row})

    @app.get("/api/audit")
    @require_user("api:audit:read")
    def audit_route() -> Response:
        actor = request.args.get("actor")
        entity = request.args.get("entity_type")
        limit = int(request.args.get("limit", "100"))
        return jsonify({"ok": True, "events": audit.list_events(g.conn, actor_user=actor, entity_type=entity, limit=limit)})

    @app.get("/api/metrics")
    @require_user("api:metrics:read")
    def metrics_route() -> Response:
        return jsonify({"ok": True, "metrics": metrics.snapshot(state)})

    @app.post("/api/import/contacts")
    @require_user("api:import:write")
    def import_contacts_route() -> Response:
        csv_text = request.get_data(as_text=True)
        result = import_module.import_contacts(g.conn, state, csv_text, g.db_user["username"])
        return jsonify({"ok": True, **result})

    @app.get("/api/export/deals.csv")
    @require_user("api:export:write")
    def export_deals_route() -> Response:
        owner = g.db_user["username"] if g.db_user["role"] == "ae" else None
        csv_text = exports.deals_csv(g.conn, owner_username=owner)
        response = Response(csv_text, mimetype="text/csv")
        response.headers["Content-Disposition"] = "attachment; filename=deals.csv"
        return response

    @app.get("/api/webhooks")
    @require_user("api:webhooks:write")
    def list_webhooks_route() -> Response:
        return jsonify({"ok": True, "webhooks": webhooks.list_webhooks(g.conn)})

    @app.post("/api/webhooks")
    @require_user("api:webhooks:write")
    def create_webhook_route() -> Response:
        data = request.get_json(silent=True) or {}
        webhook = webhooks.register_webhook(
            g.conn,
            g.db_user["username"],
            str(data.get("service_name", "")).strip() or "new-service",
            str(data.get("endpoint", "")).strip() or "http://127.0.0.1:9000/webhook",
            str(data.get("scope", "")).strip() or "deal.stage_change",
            str(data.get("secret", "")).strip() or "demo-secret",
        )
        return jsonify({"ok": True, "webhook": webhook}), 201

    @app.post("/api/deals/<deal_id>/stage")
    @require_user("api:deal:write")
    def change_deal_stage_route(deal_id: str) -> Response:
        data = request.get_json(silent=True) or {}
        next_stage = str(data.get("stage", "")).strip()
        row = deals.get_deal(g.conn, deal_id)
        if not row:
            return _json_error("not_found", 404)
        old_stage = row["stage"]
        updated = deals.update_stage(g.conn, deal_id, next_stage)
        webhooks.emit_stage_change(g.conn, g.db_user["username"], deal_id, old_stage, next_stage)
        return jsonify({"ok": True, "deal": updated})

    @app.post("/api/risk/run")
    @require_user("api:metrics:read")
    def run_risk_route() -> Response:
        return jsonify({"ok": True, **risk_engine.run_scan(g.conn)})

    @app.get("/healthz")
    def healthz() -> Response:
        return jsonify({"ok": True, "status": "ready"})

    return app
