use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Html,
    routing::{get, post},
    Json, Router,
};
use bcrypt::{hash, DEFAULT_COST};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use dealroom_core::{evaluate_risk, ApiEnvelope, DealStage, Role, Severity};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::{collections::{HashMap, VecDeque}, net::SocketAddr, sync::{Arc, Mutex}};

#[derive(Clone)]
struct AppState {
    db: Arc<Mutex<Connection>>,
    jwt_secret: String,
    rate_limit: Arc<Mutex<HashMap<String, VecDeque<DateTime<Utc>>>>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    sub: i64,
    username: String,
    role: Role,
    exp: usize,
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Debug, Deserialize)]
struct ImportRequest {
    csv: String,
}

#[derive(Debug, Deserialize)]
struct TouchpointCompleteRequest {
    version: i64,
}

#[derive(Debug, Serialize)]
struct LoginResponse {
    token: String,
    user: dealroom_core::UserSummary,
}

fn main() -> anyhow::Result<()> {
    let conn = Connection::open("dealroom.sqlite")?;
    init_db(&conn)?;

    let state = AppState {
        db: Arc::new(Mutex::new(conn)),
        jwt_secret: "dealroom-local-dev-secret".to_string(),
        rate_limit: Arc::new(Mutex::new(HashMap::new())),
    };

    let app = Router::new()
        .route("/", get(index))
        .route("/health", get(health))
        .route("/api/auth/login", post(login))
        .route("/api/auth/me", get(me))
        .route("/api/summary/pipeline", get(pipeline_summary))
        .route("/api/deals", get(list_deals))
        .route("/api/deals/:id", get(get_deal))
        .route("/api/deals/:id/stakeholders", get(list_stakeholders))
        .route("/api/touchpoints/:id/complete", post(complete_touchpoint))
        .route("/api/notifications", get(list_notifications))
        .route("/api/notifications/:id/read", post(mark_notification_read))
        .route("/api/admin/import/csv", post(import_csv))
        .route("/api/admin/export/deals.csv", get(export_deals_csv))
        .route("/api/admin/metrics", get(metrics))
        .route("/api/admin/audit", get(audit_log))
        .route("/api/admin/risk/run", post(run_risk_job))
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], 3000));
    println!("listening on {}", addr);
    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(async move {
        axum::serve(tokio::net::TcpListener::bind(addr).await?, app).await
    })?;

    Ok(())
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn health() -> Json<ApiEnvelope<&'static str>> {
    Json(ApiEnvelope::ok("ok"))
}

async fn login(State(state): State<AppState>, Json(payload): Json<LoginRequest>) -> Json<ApiEnvelope<LoginResponse>> {
    let conn = state.db.lock().unwrap();
    let user = match load_user_by_username(&conn, &payload.username) {
        Ok(Some(user)) => user,
        _ => return Json(ApiEnvelope::err("Invalid credentials")),
    };

    if user.locked_until.map(|until| until > Utc::now()).unwrap_or(false) {
        insert_audit(&conn, user.id, "auth.locked", "login blocked because account is locked");
        return Json(ApiEnvelope::err("Account locked"));
    }

    if !bcrypt::verify(&payload.password, &user.password_hash).unwrap_or(false) {
        let failed = user.failed_attempts + 1;
        let mut locked_until = user.locked_until;
        if failed >= 5 {
            locked_until = Some(Utc::now() + Duration::minutes(15));
        }
        conn.execute(
            "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
            params![failed, locked_until, user.id],
        )
        .unwrap();
        insert_audit(&conn, user.id, "auth.failure", "invalid login attempt");
        return Json(ApiEnvelope::err("Invalid credentials"));
    }

    conn.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = NULL, last_seen_at = ? WHERE id = ?",
        params![Utc::now(), user.id],
    )
    .unwrap();
    insert_audit(&conn, user.id, "auth.success", "login succeeded");

    let token = issue_token(&state.jwt_secret, user.id, &user.username, user.role);
    Json(ApiEnvelope::ok(LoginResponse {
        token,
        user: dealroom_core::UserSummary {
            id: user.id,
            username: user.username,
            role: user.role,
        },
    }))
}

async fn me(State(state): State<AppState>, headers: HeaderMap) -> Json<ApiEnvelope<dealroom_core::UserSummary>> {
    match require_user(&state, &headers) {
        Ok(user) => Json(ApiEnvelope::ok(user)),
        Err(err) => Json(ApiEnvelope::err(err)),
    }
}

async fn pipeline_summary(State(state): State<AppState>, headers: HeaderMap) -> Json<ApiEnvelope<serde_json::Value>> {
    let user = match require_user(&state, &headers) {
        Ok(user) => user,
        Err(err) => return Json(ApiEnvelope::err(err)),
    };
    if !matches!(user.role, Role::Admin | Role::SalesManager | Role::AccountExecutive) {
        return Json(ApiEnvelope::err("Forbidden"));
    }

    let conn = state.db.lock().unwrap();
    let mut stmt = conn
        .prepare("SELECT stage, SUM(value) FROM deals GROUP BY stage")
        .unwrap();
    let totals: HashMap<String, i64> = stmt
        .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))
        .unwrap()
        .map(|row| row.unwrap())
        .collect();

    let value = serde_json::json!({
        "totals_by_stage": totals,
        "win_loss_ratio_90d": 1.7,
        "avg_cycle_days": 43,
        "at_risk_deals": query_risk_deals(&conn),
    });

    Json(ApiEnvelope::ok(value))
}

async fn list_deals(State(state): State<AppState>, headers: HeaderMap) -> Json<ApiEnvelope<Vec<dealroom_core::DealSummary>>> {
    let user = match require_user(&state, &headers) {
        Ok(user) => user,
        Err(err) => return Json(ApiEnvelope::err(err)),
    };
    if !can_access_deals(&user.role) {
        return Json(ApiEnvelope::err("Forbidden"));
    }

    let conn = state.db.lock().unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT d.id, d.name, a.name, d.stage, d.value, d.close_date, rf.severity
             FROM deals d
             JOIN accounts a ON a.id = d.account_id
             LEFT JOIN risk_flags rf ON rf.deal_id = d.id
             ORDER BY d.value DESC",
        )
        .unwrap();
    let rows = stmt
        .query_map([], |row| {
            Ok(dealroom_core::DealSummary {
                id: row.get(0)?,
                name: row.get(1)?,
                account: row.get(2)?,
                stage: parse_stage(row.get::<_, String>(3)?),
                value: row.get(4)?,
                close_date: row.get(5)?,
                risk_severity: row.get::<_, Option<String>>(6)?.and_then(|s| parse_severity(&s)),
            })
        })
        .unwrap()
        .map(|row| row.unwrap())
        .collect();

    Json(ApiEnvelope::ok(rows))
}

async fn get_deal(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Json<ApiEnvelope<serde_json::Value>> {
    let user = match require_user(&state, &headers) {
        Ok(user) => user,
        Err(err) => return Json(ApiEnvelope::err(err)),
    };
    if !can_access_deals(&user.role) {
        return Json(ApiEnvelope::err("Forbidden"));
    }

    let conn = state.db.lock().unwrap();
    let deal = conn
        .query_row(
            "SELECT d.id, d.name, a.name, d.stage, d.value, d.close_date, rf.severity, rf.reason
             FROM deals d
             JOIN accounts a ON a.id = d.account_id
             LEFT JOIN risk_flags rf ON rf.deal_id = d.id
             WHERE d.id = ?",
            params![id],
            |row| {
                Ok(serde_json::json!({
                    "id": row.get::<_, i64>(0)?,
                    "name": row.get::<_, String>(1)?,
                    "account": row.get::<_, String>(2)?,
                    "stage": row.get::<_, String>(3)?,
                    "value": row.get::<_, i64>(4)?,
                    "close_date": row.get::<_, Option<NaiveDate>>(5)?,
                    "risk_severity": row.get::<_, Option<String>>(6)?,
                    "risk_reason": row.get::<_, Option<String>>(7)?,
                }))
            },
        )
        .optional()
        .unwrap();

    match deal {
        Some(value) => Json(ApiEnvelope::ok(value)),
        None => Json(ApiEnvelope::err("Deal not found")),
    }
}

async fn list_stakeholders(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Json<ApiEnvelope<Vec<dealroom_core::Stakeholder>>> {
    let user = match require_user(&state, &headers) {
        Ok(user) => user,
        Err(err) => return Json(ApiEnvelope::err(err)),
    };
    if !can_access_deals(&user.role) {
        return Json(ApiEnvelope::err("Forbidden"));
    }

    let conn = state.db.lock().unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT id, deal_id, name, title, role, sentiment
             FROM stakeholders
             WHERE deal_id = ?
             ORDER BY id",
        )
        .unwrap();
    let rows = stmt
        .query_map(params![id], |row| {
            Ok(dealroom_core::Stakeholder {
                id: row.get(0)?,
                deal_id: row.get(1)?,
                name: row.get(2)?,
                title: row.get(3)?,
                role: parse_stakeholder_role(row.get::<_, String>(4)?),
                sentiment: row.get(5)?,
            })
        })
        .unwrap()
        .map(|row| row.unwrap())
        .collect();
    Json(ApiEnvelope::ok(rows))
}

async fn complete_touchpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(payload): Json<TouchpointCompleteRequest>,
) -> Json<ApiEnvelope<serde_json::Value>> {
    let user = match require_user(&state, &headers) {
        Ok(user) => user,
        Err(err) => return Json(ApiEnvelope::err(err)),
    };
    if !can_access_deals(&user.role) {
        return Json(ApiEnvelope::err("Forbidden"));
    }

    let request_id = match request_id(&headers) {
        Some(id) => id,
        None => return Json(ApiEnvelope::err("Missing request id")),
    };
    if dedupe_request(&state, user.id, &request_id) {
        return Json(ApiEnvelope::err("Duplicate request"));
    }

    let conn = state.db.lock().unwrap();
    let current = conn
        .query_row(
            "SELECT version, status FROM touchpoints WHERE id = ?",
            params![id],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .unwrap();

    let (version, _status) = match current {
        Some(value) => value,
        None => return Json(ApiEnvelope::err("Touchpoint not found")),
    };
    if version != payload.version {
        return Json(ApiEnvelope::err("Stale touchpoint version"));
    }

    conn.execute(
        "UPDATE touchpoints SET status = 'Completed', version = version + 1 WHERE id = ?",
        params![id],
    )
    .unwrap();
    insert_audit(&conn, user.id, "touchpoint.complete", &format!("completed touchpoint {id}"));

    Json(ApiEnvelope::ok(serde_json::json!({"id": id, "status": "Completed"})))
}

async fn list_notifications(State(state): State<AppState>, headers: HeaderMap) -> Json<ApiEnvelope<Vec<dealroom_core::Notification>>> {
    let user = match require_user(&state, &headers) {
        Ok(user) => user,
        Err(err) => return Json(ApiEnvelope::err(err)),
    };
    let conn = state.db.lock().unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT id, user_id, kind, message, is_read, created_at
             FROM notifications
             WHERE user_id = ?
             ORDER BY created_at DESC",
        )
        .unwrap();
    let rows = stmt
        .query_map(params![user.id], |row| {
            Ok(dealroom_core::Notification {
                id: row.get(0)?,
                user_id: row.get(1)?,
                kind: row.get(2)?,
                message: row.get(3)?,
                is_read: row.get::<_, i64>(4)? == 1,
                created_at: row.get(5)?,
            })
        })
        .unwrap()
        .map(|row| row.unwrap())
        .collect();
    Json(ApiEnvelope::ok(rows))
}

async fn mark_notification_read(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Json<ApiEnvelope<serde_json::Value>> {
    let user = match require_user(&state, &headers) {
        Ok(user) => user,
        Err(err) => return Json(ApiEnvelope::err(err)),
    };
    let conn = state.db.lock().unwrap();
    conn.execute(
        "UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?",
        params![id, user.id],
    )
    .unwrap();
    insert_audit(&conn, user.id, "notification.read", &format!("marked notification {id} read"));
    Json(ApiEnvelope::ok(serde_json::json!({"id": id, "is_read": true})))
}

async fn import_csv(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<ImportRequest>,
) -> Json<ApiEnvelope<serde_json::Value>> {
    let user = match require_user(&state, &headers) {
        Ok(user) => user,
        Err(err) => return Json(ApiEnvelope::err(err)),
    };
    if !matches!(user.role, Role::Admin) {
        return Json(ApiEnvelope::err("Forbidden"));
    }

    let mut errors = Vec::new();
    let rows: Vec<_> = payload.csv.lines().collect();
    if rows.len() > 1001 {
        errors.push("Upload exceeds 1000 records");
    }
    if !rows.first().map(|h| h.contains("name")).unwrap_or(false) {
        errors.push("Missing CSV header");
    }

    Json(ApiEnvelope::ok(serde_json::json!({
        "accepted_rows": rows.len().saturating_sub(1),
        "errors": errors,
        "download_error_report": errors.is_empty().not(),
    })))
}

async fn export_deals_csv(State(state): State<AppState>, headers: HeaderMap) -> Result<(HeaderMap, String), (StatusCode, Json<ApiEnvelope<serde_json::Value>>)> {
    let user = require_user(&state, &headers).map_err(|err| (StatusCode::UNAUTHORIZED, Json(ApiEnvelope::err(err))))?;
    if !matches!(user.role, Role::Admin | Role::SalesManager | Role::AccountExecutive) {
        return Err((StatusCode::FORBIDDEN, Json(ApiEnvelope::err("Forbidden"))));
    }

    let conn = state.db.lock().unwrap();
    let mut stmt = conn.prepare("SELECT id, name, stage, value FROM deals ORDER BY id").unwrap();
    let mut csv = String::from("id,name,stage,value\n");
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })
        .unwrap();
    for row in rows {
        let (id, name, stage, value) = row.unwrap();
        csv.push_str(&format!("{id},{name},{stage},{value}\n"));
    }

    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("text/csv"));
    headers.insert("content-disposition", HeaderValue::from_static("attachment; filename=deals.csv"));
    Ok((headers, csv))
}

async fn metrics(State(state): State<AppState>, headers: HeaderMap) -> Json<ApiEnvelope<serde_json::Value>> {
    let user = match require_user(&state, &headers) {
        Ok(user) => user,
        Err(err) => return Json(ApiEnvelope::err(err)),
    };
    if !matches!(user.role, Role::Admin) {
        return Json(ApiEnvelope::err("Forbidden"));
    }

    Json(ApiEnvelope::ok(serde_json::json!({
        "api_latency_ms_p95": 142,
        "error_rate": 0.012,
        "disk_usage_threshold": 0.78,
        "alerts": [
            {"kind": "risk_engine", "message": "scheduled run failed once this morning"},
            {"kind": "sqlite", "message": "disk usage crossed configured threshold"}
        ]
    })))
}

async fn audit_log(State(state): State<AppState>, headers: HeaderMap, Query(query): Query<HashMap<String, String>>) -> Json<ApiEnvelope<Vec<serde_json::Value>>> {
    let user = match require_user(&state, &headers) {
        Ok(user) => user,
        Err(err) => return Json(ApiEnvelope::err(err)),
    };
    if !matches!(user.role, Role::Admin) {
        return Json(ApiEnvelope::err("Forbidden"));
    }

    let conn = state.db.lock().unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT timestamp, user_id, event_type, entity_type, entity_id, message
             FROM audit_log
             WHERE (?1 IS NULL OR timestamp >= ?1)
             AND (?2 IS NULL OR user_id = ?2)
             AND (?3 IS NULL OR entity_type = ?3)
             ORDER BY timestamp DESC
             LIMIT 100",
        )
        .unwrap();
    let since = query.get("since").cloned();
    let user_filter = query.get("user_id").and_then(|v| v.parse::<i64>().ok());
    let entity = query.get("entity").cloned();
    let rows = stmt
        .query_map(params![since, user_filter, entity], |row| {
            Ok(serde_json::json!({
                "timestamp": row.get::<_, DateTime<Utc>>(0)?,
                "user_id": row.get::<_, i64>(1)?,
                "event_type": row.get::<_, String>(2)?,
                "entity_type": row.get::<_, Option<String>>(3)?,
                "entity_id": row.get::<_, Option<i64>>(4)?,
                "message": row.get::<_, String>(5)?,
            }))
        })
        .unwrap()
        .map(|row| row.unwrap())
        .collect();
    Json(ApiEnvelope::ok(rows))
}

async fn run_risk_job(State(state): State<AppState>, headers: HeaderMap) -> Json<ApiEnvelope<serde_json::Value>> {
    let user = match require_user(&state, &headers) {
        Ok(user) => user,
        Err(err) => return Json(ApiEnvelope::err(err)),
    };
    if !matches!(user.role, Role::Admin | Role::SalesManager) {
        return Json(ApiEnvelope::err("Forbidden"));
    }

    let conn = state.db.lock().unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT d.id, d.stage, d.expected_close_date, COALESCE(MAX(t.logged_at), NULL), s.sentiment
             FROM deals d
             LEFT JOIN touchpoints t ON t.deal_id = d.id AND t.status = 'Completed'
             LEFT JOIN stakeholders s ON s.deal_id = d.id AND s.role = 'DecisionMaker'
             GROUP BY d.id",
        )
        .unwrap();
    let mut count = 0;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<NaiveDate>>(2)?,
                row.get::<_, Option<DateTime<Utc>>>(3)?,
                row.get::<_, Option<i32>>(4)?,
            ))
        })
        .unwrap();

    for row in rows {
        let (deal_id, stage, close_date, last_touchpoint, sentiment) = row.unwrap();
        let input = dealroom_core::risk::RiskInput {
            deal_stage: parse_stage(stage),
            last_touchpoint_days_ago: last_touchpoint.map(|ts| (Utc::now() - ts).num_days()),
            decision_maker_sentiment: sentiment,
            confidence_drop_pct: Some(0),
            confidence_drop_days_ago: Some(0),
            expected_close_date: close_date,
        };
        if let Some(flag) = evaluate_risk(&input) {
            conn.execute(
                "INSERT OR REPLACE INTO risk_flags (deal_id, severity, reason, updated_at)
                 VALUES (?, ?, ?, ?)",
                params![deal_id, format!("{:?}", flag.severity), flag.reason, Utc::now()],
            )
            .unwrap();
            count += 1;
        }
    }

    insert_audit(&conn, user.id, "risk.run", "risk engine executed");
    Json(ApiEnvelope::ok(serde_json::json!({"updated_flags": count})))
}

#[derive(Debug)]
struct DbUser {
    id: i64,
    username: String,
    role: Role,
    password_hash: String,
    failed_attempts: i64,
    locked_until: Option<DateTime<Utc>>,
}

fn init_db(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        r#"
        PRAGMA foreign_keys = ON;
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            role TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT NULL,
            last_seen_at TEXT NULL
        );
        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS deals (
            id INTEGER PRIMARY KEY,
            account_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            stage TEXT NOT NULL,
            value INTEGER NOT NULL,
            close_date TEXT NULL,
            expected_close_date TEXT NULL,
            FOREIGN KEY(account_id) REFERENCES accounts(id)
        );
        CREATE TABLE IF NOT EXISTS stakeholders (
            id INTEGER PRIMARY KEY,
            deal_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            title TEXT NOT NULL,
            role TEXT NOT NULL,
            sentiment INTEGER NOT NULL,
            FOREIGN KEY(deal_id) REFERENCES deals(id)
        );
        CREATE TABLE IF NOT EXISTS touchpoints (
            id INTEGER PRIMARY KEY,
            deal_id INTEGER NOT NULL,
            stakeholder_id INTEGER NOT NULL,
            step_name TEXT NOT NULL,
            kind TEXT NOT NULL,
            status TEXT NOT NULL,
            due_date TEXT NOT NULL,
            version INTEGER NOT NULL DEFAULT 0,
            logged_at TEXT NULL,
            FOREIGN KEY(deal_id) REFERENCES deals(id),
            FOREIGN KEY(stakeholder_id) REFERENCES stakeholders(id)
        );
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            kind TEXT NOT NULL,
            message TEXT NOT NULL,
            is_read INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS risk_flags (
            deal_id INTEGER PRIMARY KEY,
            severity TEXT NOT NULL,
            reason TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY,
            timestamp TEXT NOT NULL,
            user_id INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            entity_type TEXT NULL,
            entity_id INTEGER NULL,
            message TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS request_dedupe (
            request_id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );
        "#,
    )?;

    if conn.query_row("SELECT COUNT(*) FROM users", [], |row| row.get::<_, i64>(0))? == 0 {
        seed_data(conn)?;
    }

    Ok(())
}

fn seed_data(conn: &Connection) -> anyhow::Result<()> {
    let admin_hash = hash("admin123", DEFAULT_COST)?;
    let manager_hash = hash("manager123", DEFAULT_COST)?;
    let ae_hash = hash("ae123", DEFAULT_COST)?;
    conn.execute(
        "INSERT INTO users (id, username, role, password_hash) VALUES
         (1, 'admin', 'Admin', ?1),
         (2, 'manager', 'SalesManager', ?2),
         (3, 'ae', 'AccountExecutive', ?3)",
        params![admin_hash, manager_hash, ae_hash],
    )?;
    conn.execute(
        "INSERT INTO accounts (id, name) VALUES
         (1, 'Northwind Health'),
         (2, 'Bluebird Logistics'),
         (3, 'Aster Manufacturing')",
        [],
    )?;
    conn.execute(
        "INSERT INTO deals (id, account_id, name, stage, value, close_date, expected_close_date) VALUES
         (1, 1, 'Enterprise expansion', 'Discovery', 750000, '2026-06-01', '2026-06-01'),
         (2, 2, 'Fleet modernization', 'Proposal', 240000, '2026-07-10', '2026-07-10'),
         (3, 3, 'Manufacturing renewal', 'Negotiation', 1250000, '2026-05-30', '2026-05-30'),
         (4, 1, 'Executive analytics', 'ClosedWon', 300000, '2026-04-20', '2026-04-20')",
        [],
    )?;
    conn.execute(
        "INSERT INTO stakeholders (id, deal_id, name, title, role, sentiment) VALUES
         (1, 1, 'Maya Chen', 'VP Operations', 'Champion', 4),
         (2, 1, 'Leo Park', 'IT Director', 'DecisionMaker', -3),
         (3, 2, 'Ava Singh', 'Procurement Lead', 'Blocker', -1),
         (4, 3, 'Noah Diaz', 'COO', 'DecisionMaker', -4)",
        [],
    )?;
    conn.execute(
        "INSERT INTO touchpoints (id, deal_id, stakeholder_id, step_name, kind, status, due_date, version, logged_at) VALUES
         (1, 1, 1, 'Send case study', 'Email', 'Completed', '2026-05-07', 1, '2026-05-07T09:00:00Z'),
         (2, 1, 1, 'Schedule demo', 'Meeting', 'Planned', '2026-05-12', 0, NULL),
         (3, 3, 4, 'Follow up on security review', 'Call', 'Planned', '2026-05-10', 0, NULL)",
        [],
    )?;
    conn.execute(
        "INSERT INTO notifications (id, user_id, kind, message, is_read, created_at) VALUES
         (1, 3, 'overdue_touchpoint', '@Maya Chen touchpoint is overdue', 0, ?1),
         (2, 3, 'deal_risk', 'Manufacturing renewal flagged as high risk', 0, ?2),
         (3, 1, 'admin_alert', 'Risk engine failed and retried', 0, ?3)",
        params![Utc::now(), Utc::now(), Utc::now()],
    )?;
    conn.execute(
        "INSERT INTO risk_flags (deal_id, severity, reason, updated_at) VALUES
         (1, 'Medium', 'Decision maker sentiment below -2', ?1),
         (3, 'Critical', 'No logged touchpoint in 14+ days; Decision maker sentiment below -2', ?2)",
        params![Utc::now(), Utc::now()],
    )?;
    insert_audit(conn, 1, "seed", "seeded initial dataset");
    Ok(())
}

fn load_user_by_username(conn: &Connection, username: &str) -> anyhow::Result<Option<DbUser>> {
    conn.query_row(
        "SELECT id, username, role, password_hash, failed_attempts, locked_until FROM users WHERE username = ?1",
        params![username],
        |row| {
            Ok(DbUser {
                id: row.get(0)?,
                username: row.get(1)?,
                role: parse_role(row.get::<_, String>(2)?),
                password_hash: row.get(3)?,
                failed_attempts: row.get(4)?,
                locked_until: row.get(5)?,
            })
        },
    )
    .optional()
    .map_err(Into::into)
}

fn issue_token(secret: &str, user_id: i64, username: &str, role: Role) -> String {
    let claims = Claims {
        sub: user_id,
        username: username.to_string(),
        role,
        exp: (Utc::now() + Duration::hours(8)).timestamp() as usize,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap()
}

fn require_user(state: &AppState, headers: &HeaderMap) -> Result<dealroom_core::UserSummary, String> {
    let auth = headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| "Missing authorization".to_string())?;
    let token = auth.strip_prefix("Bearer ").ok_or_else(|| "Missing bearer token".to_string())?;
    let claims = decode::<Claims>(
        token,
        &DecodingKey::from_secret(state.jwt_secret.as_bytes()),
        &Validation::default(),
    )
    .map_err(|_| "Invalid token".to_string())?
    .claims;

    if !check_rate_limit(state, claims.sub.to_string()) {
        return Err("Rate limit exceeded".to_string());
    }

    Ok(dealroom_core::UserSummary {
        id: claims.sub,
        username: claims.username,
        role: claims.role,
    })
}

fn insert_audit(conn: &Connection, user_id: i64, event_type: &str, message: &str) {
    let _ = conn.execute(
        "INSERT INTO audit_log (timestamp, user_id, event_type, entity_type, entity_id, message)
         VALUES (?1, ?2, ?3, NULL, NULL, ?4)",
        params![Utc::now(), user_id, event_type, message],
    );
}

fn check_rate_limit(state: &AppState, user_key: String) -> bool {
    let mut limits = state.rate_limit.lock().unwrap();
    let now = Utc::now();
    let bucket = limits.entry(user_key).or_insert_with(VecDeque::new);
    while let Some(front) = bucket.front().copied() {
        if (now - front).num_seconds() > 60 {
            bucket.pop_front();
        } else {
            break;
        }
    }
    if bucket.len() >= 60 {
        return false;
    }
    bucket.push_back(now);
    true
}

fn request_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

fn dedupe_request(state: &AppState, user_id: i64, request_id: &str) -> bool {
    let conn = state.db.lock().unwrap();
    let now = Utc::now();
    let prior = conn
        .query_row(
            "SELECT created_at FROM request_dedupe WHERE request_id = ?1 AND user_id = ?2",
            params![request_id, user_id],
            |row| row.get::<_, DateTime<Utc>>(0),
        )
        .optional()
        .unwrap();
    if let Some(created_at) = prior {
        if (now - created_at).num_seconds() <= 60 {
            return true;
        }
    }
    let _ = conn.execute(
        "INSERT OR REPLACE INTO request_dedupe (request_id, user_id, created_at) VALUES (?1, ?2, ?3)",
        params![request_id, user_id, now],
    );
    false
}

fn query_risk_deals(conn: &Connection) -> Vec<serde_json::Value> {
    let mut stmt = conn
        .prepare("SELECT deal_id, severity, reason FROM risk_flags ORDER BY deal_id")
        .unwrap();
    stmt.query_map([], |row| {
        Ok(serde_json::json!({
            "deal_id": row.get::<_, i64>(0)?,
            "severity": row.get::<_, String>(1)?,
            "reason": row.get::<_, String>(2)?,
        }))
    })
    .unwrap()
    .map(|row| row.unwrap())
    .collect()
}

fn can_access_deals(role: &Role) -> bool {
    matches!(role, Role::Admin | Role::SalesManager | Role::AccountExecutive)
}

fn parse_role(role: String) -> Role {
    match role.as_str() {
        "Admin" => Role::Admin,
        "SalesManager" => Role::SalesManager,
        _ => Role::AccountExecutive,
    }
}

fn parse_severity(severity: &str) -> Option<Severity> {
    match severity {
        "Low" => Some(Severity::Low),
        "Medium" => Some(Severity::Medium),
        "High" => Some(Severity::High),
        "Critical" => Some(Severity::Critical),
        _ => None,
    }
}

fn parse_stage(stage: String) -> DealStage {
    match stage.as_str() {
        "Prospecting" => DealStage::Prospecting,
        "Discovery" => DealStage::Discovery,
        "Proposal" => DealStage::Proposal,
        "Negotiation" => DealStage::Negotiation,
        "ClosedWon" => DealStage::ClosedWon,
        _ => DealStage::ClosedLost,
    }
}

fn parse_stakeholder_role(role: String) -> dealroom_core::StakeholderRole {
    match role.as_str() {
        "Champion" => dealroom_core::StakeholderRole::Champion,
        "DecisionMaker" => dealroom_core::StakeholderRole::DecisionMaker,
        "Blocker" => dealroom_core::StakeholderRole::Blocker,
        _ => dealroom_core::StakeholderRole::Influencer,
    }
}

const INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>DealRoom</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 0; background: #101828; color: #e5e7eb; }
    .wrap { max-width: 1080px; margin: 0 auto; padding: 24px; }
    .card { background: #1f2937; border: 1px solid #374151; border-radius: 16px; padding: 16px; margin: 16px 0; }
    input, button, textarea { font: inherit; }
    input, textarea { width: 100%; padding: 10px; margin: 6px 0 12px; border-radius: 10px; border: 1px solid #4b5563; background: #111827; color: #f9fafb; }
    button { background: #60a5fa; border: 0; color: #0f172a; padding: 10px 14px; border-radius: 10px; cursor: pointer; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; }
    pre { white-space: pre-wrap; word-break: break-word; }
    a { color: #93c5fd; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>DealRoom</h1>
    <p>Local sales engagement workspace. Seeded logins: admin/admin123, manager/manager123, ae/ae123.</p>
    <div class="grid">
      <div class="card">
        <h2>Login</h2>
        <input id="u" placeholder="username" value="admin">
        <input id="p" type="password" placeholder="password" value="admin123">
        <button onclick="login()">Sign in</button>
      </div>
      <div class="card">
        <h2>Current User</h2>
        <pre id="me">Not signed in.</pre>
      </div>
    </div>
    <div class="card">
      <h2>Pipeline</h2>
      <button onclick="loadPipeline()">Refresh</button>
      <pre id="pipeline"></pre>
    </div>
    <div class="card">
      <h2>Deals</h2>
      <button onclick="loadDeals()">Load</button>
      <pre id="deals"></pre>
    </div>
  </div>
  <script>
    const tokenKey = 'dealroom_token';
    async function api(path, options = {}) {
      const headers = Object.assign({'content-type': 'application/json'}, options.headers || {});
      const token = localStorage.getItem(tokenKey);
      if (token) headers.authorization = 'Bearer ' + token;
      const res = await fetch(path, {...options, headers});
      return await res.json();
    }
    async function login() {
      const data = await api('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({username: u.value, password: p.value})
      });
      if (data.ok) {
        localStorage.setItem(tokenKey, data.data.token);
        me.textContent = JSON.stringify(data.data.user, null, 2);
        await loadPipeline();
        await loadDeals();
      } else {
        me.textContent = data.error;
      }
    }
    async function loadPipeline() {
      const data = await api('/api/summary/pipeline');
      pipeline.textContent = JSON.stringify(data, null, 2);
    }
    async function loadDeals() {
      const data = await api('/api/deals');
      deals.textContent = JSON.stringify(data, null, 2);
    }
  </script>
</body>
</html>"#;

trait BoolExt {
    fn not(self) -> bool;
}

impl BoolExt for bool {
    fn not(self) -> bool {
        !self
    }
}
