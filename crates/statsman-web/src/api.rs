//! The JSON API. Every route except login needs a session.
//! Changes take a JSON body, which other web sites cannot send here.

use crate::App;
use crate::auth::{self, LoginResult, User};
use crate::{account, settings, staff, webserver};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Extension, Json, Router, middleware};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::FromRow;
use statsman_core::db::{NewServer, ServerType};
use statsman_core::report::{Report, plain_ip};
use statsman_core::{db, dnas, publish, rules as access};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

pub enum ApiError {
    /// Not logged in.
    Denied(&'static str),
    /// Logged in, but not allowed to.
    Forbidden(&'static str),
    /// Allowed, after proving again who they are.
    Confirm,
    TooMany,
    Bad(String),
    NotFound,
    Internal(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(e: E) -> Self {
        Self::Internal(e.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::Denied(m) => (StatusCode::UNAUTHORIZED, m.to_string()),
            Self::Forbidden(m) => (StatusCode::FORBIDDEN, m.to_string()),
            Self::Confirm => {
                let body = json!({ "error": "please confirm that it is you", "confirm": true });
                return (StatusCode::FORBIDDEN, Json(body)).into_response();
            }
            Self::TooMany => (
                StatusCode::TOO_MANY_REQUESTS,
                "too many failed logins, wait 5 minutes".to_string(),
            ),
            Self::Bad(m) => (StatusCode::BAD_REQUEST, m),
            Self::NotFound => (StatusCode::NOT_FOUND, "not found".to_string()),
            Self::Internal(e) => {
                tracing::error!("web request failed: {e:#}");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error, see the log".to_string())
            }
        };
        (status, Json(json!({ "error": message }))).into_response()
    }
}

pub type ApiResult = Result<Json<Value>, ApiError>;

/// Problems the user can fix, as opposed to database trouble.
pub fn bad(e: anyhow::Error) -> ApiError {
    if e.downcast_ref::<sqlx::Error>().is_some() {
        ApiError::Internal(e)
    } else {
        ApiError::Bad(format!("{e:#}"))
    }
}

pub fn router(app: App) -> Router {
    routes()
        .layer(middleware::from_fn_with_state(app.clone(), auth::require_login))
        .route("/login", post(login))
        .route("/passkey/start", post(account::passkey_login_start))
        .route("/passkey/finish", post(account::passkey_login_finish))
        .with_state(app)
}

/// SPOI: no login; only the desktop app's own window can reach this.
pub fn local_router(app: App) -> Router {
    routes()
        .layer(Extension(User {
            id: 0,
            name: "local".into(),
            admin: true,
            must_change: false,
            local: true,
        }))
        .with_state(app)
}

fn routes() -> Router<App> {
    Router::new()
        .route("/me", get(me))
        .route("/logout", post(logout))
        .route("/overview", get(overview))
        .route("/collector", post(set_collector))
        .route("/servers", post(add_server))
        .route("/servers/{id}", patch(change_server).delete(delete_server))
        .route("/settings", get(settings::get).put(settings::put))
        .route("/restart", post(settings::restart))
        .route("/web", get(webserver::status).post(webserver::set_running))
        .route("/staff", get(staff::list).post(staff::add))
        .route("/staff/{id}", patch(staff::change).delete(staff::remove))
        .route("/staff/{id}/reset", post(staff::reset))
        .route("/account", get(account::get))
        .route("/account/password", post(account::password))
        .route("/account/passwordless", post(account::passwordless))
        .route("/account/confirm", post(account::confirm))
        .route("/account/confirm/start", post(account::confirm_start))
        .route("/account/confirm/finish", post(account::confirm_finish))
        .route("/account/totp/start", post(account::totp_start))
        .route("/account/totp/finish", post(account::totp_finish))
        .route("/account/totp", delete(account::totp_remove))
        .route("/account/passkeys/start", post(account::passkey_add_start))
        .route("/account/passkeys/finish", post(account::passkey_add_finish))
        .route("/account/passkeys/{id}", delete(account::passkey_remove))
        .route("/templates", get(settings::templates))
        .route("/servers/{id}/history", get(server_history))
        .route("/mounts/{id}/history", get(mount_history))
        .route("/mounts/{id}/songs", get(songs))
        .route("/report", get(report))
        .route("/listeners", get(listeners))
        .route("/rules", get(rules).post(add_rule))
        .route("/rules/{id}", delete(remove_rule))
        .route("/uploads", get(uploads).post(settings::add_upload))
        .route("/uploads/{id}", patch(change_upload).delete(settings::remove_upload))
        .route("/uploads/{id}/preview", get(preview))
        .route("/events", get(events))
        .route("/wait", get(wait))
        .fallback(|| async { ApiError::NotFound })
}

#[derive(Deserialize)]
struct Login {
    username: String,
    password: String,
    code: Option<String>,
}

async fn login(
    State(app): State<App>,
    ConnectInfo(from): ConnectInfo<SocketAddr>,
    Json(body): Json<Login>,
) -> Result<Response, ApiError> {
    let code = body.code.as_deref();
    Ok(match auth::login(&app, from.ip(), &body.username, body.password, code).await? {
        LoginResult::In(cookie) => with_cookie(cookie),
        LoginResult::NeedCode => Json(json!({ "need_code": true })).into_response(),
    })
}

pub fn with_cookie(cookie: String) -> Response {
    ([(header::SET_COOKIE, cookie)], Json(json!({ "ok": true }))).into_response()
}

#[derive(Deserialize)]
struct Empty {}

async fn logout(
    State(app): State<App>,
    headers: HeaderMap,
    Json(Empty {}): Json<Empty>,
) -> Result<Response, ApiError> {
    let cookie = auth::logout(&app, &headers).await?;
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({ "ok": true }))).into_response())
}

async fn me(Extension(user): Extension<User>) -> Json<Value> {
    Json(
        json!({ "user": user.name, "local": user.local, "admin": user.admin, "must_change": user.must_change }),
    )
}

#[derive(FromRow)]
struct MountRow {
    id: u32,
    server_id: u32,
    mount: String,
    is_live: bool,
    stream_name: String,
    genre: String,
    content_type: String,
    bitrate_kbps: Option<i64>,
    listeners: Option<i64>,
    listener_peak: Option<i64>,
    title: Option<String>,
}

async fn overview(State(app): State<App>) -> ApiResult {
    let rows: Vec<MountRow> = sqlx::query_as(
        "SELECT m.id, m.server_id, m.mount, m.is_live, m.stream_name, m.genre, m.content_type,
                m.bitrate_kbps, x.listeners, x.listener_peak, s.title
         FROM mounts m
         LEFT JOIN mount_samples x ON x.mount_id = m.id
           AND x.ts = (SELECT MAX(ts) FROM mount_samples y WHERE y.mount_id = m.id)
         LEFT JOIN song_history s ON s.mount_id = m.id AND s.ended_at IS NULL
         ORDER BY m.mount",
    )
    .fetch_all(&app.db)
    .await?;
    let mut mounts: HashMap<u32, Vec<Value>> = HashMap::new();
    for m in rows {
        mounts.entry(m.server_id).or_default().push(json!({
            "id": m.id, "mount": m.mount, "live": m.is_live, "name": m.stream_name,
            "genre": m.genre, "type": m.content_type, "bitrate_kbps": m.bitrate_kbps,
            "listeners": m.listeners.filter(|_| m.is_live),
            "peak": m.listener_peak.filter(|_| m.is_live), "title": m.title,
        }));
    }
    let servers: Vec<Value> = db::server_statuses(&app.db)
        .await?
        .into_iter()
        .map(|s| {
            json!({
                "id": s.id, "name": s.name, "type": s.server_type, "url": s.base_url,
                "ban_file": s.ban_file, "rules_error": s.rules_error, "enabled": s.enabled,
                "interval_s": s.poll_interval_s, "admin_user": s.admin_user,
                "last_ok": s.last_ok_at.map(|t| t.timestamp()), "error": s.last_error,
                "listeners": s.listeners, "mounts": mounts.remove(&s.id).unwrap_or_default(),
            })
        })
        .collect();
    Ok(Json(json!({
        "collecting": db::collector_running(&app.db).await?,
        "version": env!("CARGO_PKG_VERSION"),
        "servers": servers,
    })))
}

#[derive(Deserialize)]
struct CollectorChange {
    running: bool,
}

async fn set_collector(State(app): State<App>, Json(c): Json<CollectorChange>) -> ApiResult {
    db::set_collector_running(&app.db, c.running).await?;
    app.updates.send_modify(|n| *n += 1);
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddServer {
    name: String,
    #[serde(default = "dnas_type", rename = "type")]
    server_type: ServerType,
    ban_file: Option<String>,
    url: String,
    interval_s: u32,
    admin_user: Option<String>,
    admin_password: Option<String>,
}

fn dnas_type() -> ServerType {
    ServerType::Dnas
}

async fn add_server(State(app): State<App>, Json(s): Json<AddServer>) -> ApiResult {
    let url = dnas::normalize_url(&s.url).map_err(bad)?;
    let admin = admin_login(&s.admin_user, &s.admin_password)?;
    let ban_file = s.ban_file.as_deref().unwrap_or("").trim();
    if !ban_file.is_empty() {
        publish::parse_target(ban_file).map_err(bad)?;
    }
    let new = NewServer {
        name: &s.name,
        server_type: s.server_type,
        base_url: &url,
        interval_s: s.interval_s,
        admin,
    };
    let id = db::add_server(&app.db, &app.vault, new).await.map_err(bad)?;
    if let Some(server) = db::server_by_id(&app.db, id).await? {
        db::set_ban_file(&app.db, &server, ban_file).await.map_err(bad)?;
    }
    app.updates.send_modify(|n| *n += 1);
    Ok(Json(json!({ "id": id })))
}

fn admin_login<'a>(
    user: &'a Option<String>,
    password: &'a Option<String>,
) -> Result<Option<(&'a str, &'a str)>, ApiError> {
    match (user.as_deref().unwrap_or(""), password.as_deref().unwrap_or("")) {
        ("", "") => Ok(None),
        ("", _) | (_, "") => Err(ApiError::Bad("enter both admin user and password".into())),
        both => Ok(Some(both)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerChange {
    ban_file: Option<String>,
    enabled: Option<bool>,
    interval_s: Option<u32>,
    admin_user: Option<String>,
    admin_password: Option<String>,
}

async fn change_server(
    State(app): State<App>,
    Path(id): Path<u32>,
    Json(c): Json<ServerChange>,
) -> ApiResult {
    let server = db::server_by_id(&app.db, id).await?.ok_or(ApiError::NotFound)?;
    let admin = admin_login(&c.admin_user, &c.admin_password)?;
    if let Some(target) = &c.ban_file {
        db::set_ban_file(&app.db, &server, target).await.map_err(bad)?;
    }
    if let Some(interval) = c.interval_s {
        db::set_interval(&app.db, id, interval).await.map_err(bad)?;
    }
    if let Some((user, password)) = admin {
        db::set_admin(&app.db, &app.vault, &server, user, password).await?;
    }
    if let Some(enabled) = c.enabled {
        db::set_enabled(&app.db, id, enabled).await?;
    }
    app.updates.send_modify(|n| *n += 1);
    Ok(Json(json!({ "ok": true })))
}

async fn delete_server(State(app): State<App>, Path(id): Path<u32>) -> ApiResult {
    db::delete_server(&app.db, id).await.map_err(bad)?;
    app.updates.send_modify(|n| *n += 1);
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct Range {
    hours: u32,
}

/// One chart point. Averages and peaks are the same for single samples.
#[derive(FromRow)]
struct Point {
    t: DateTime<Utc>,
    avg: Option<f64>,
    peak: Option<i64>,
    read: Option<i64>,
    sent: Option<i64>,
}

/// Picks the summary level that gives a few hundred points.
/// None means individual samples.
fn bucket_for(hours: u32) -> Option<u32> {
    match hours {
        0..=6 => None,
        7..=72 => Some(300),
        73..=1440 => Some(3600),
        _ => Some(86400),
    }
}

const MOUNT_RAW: &str = "SELECT ts AS t, CAST(listeners AS DOUBLE) AS avg, listeners AS peak,
       bytes_read_delta AS `read`, bytes_sent_delta AS sent
     FROM mount_samples WHERE mount_id = ? AND ts > UTC_TIMESTAMP() - INTERVAL ? HOUR ORDER BY ts";
const SERVER_RAW: &str = "SELECT ts AS t, CAST(listeners AS DOUBLE) AS avg, listeners AS peak,
       kbytes_read_delta * 1024 AS `read`, kbytes_sent_delta * 1024 AS sent
     FROM server_samples WHERE server_id = ? AND ts > UTC_TIMESTAMP() - INTERVAL ? HOUR ORDER BY ts";
const MOUNT_SUMMARY: &str =
    "SELECT start AS t, CAST(listeners_sum / NULLIF(samples, 0) AS DOUBLE) AS avg,
       listeners_max AS peak, bytes_read AS `read`, bytes_sent AS sent
     FROM mount_rollups WHERE mount_id = ? AND start > UTC_TIMESTAMP() - INTERVAL ? HOUR
       AND bucket_s = ? ORDER BY start";
const SERVER_SUMMARY: &str =
    "SELECT start AS t, CAST(listeners_sum / NULLIF(samples, 0) AS DOUBLE) AS avg,
       listeners_max AS peak, bytes_read AS `read`, bytes_sent AS sent
     FROM server_rollups WHERE server_id = ? AND start > UTC_TIMESTAMP() - INTERVAL ? HOUR
       AND bucket_s = ? ORDER BY start";

async fn history(
    app: &App,
    raw: &'static str,
    summary: &'static str,
    id: u32,
    hours: u32,
) -> ApiResult {
    let hours = hours.clamp(1, 24 * 366 * 5);
    let bucket = bucket_for(hours);
    let query = sqlx::query_as(if bucket.is_some() { summary } else { raw }).bind(id).bind(hours);
    let points: Vec<Point> = match bucket {
        Some(b) => query.bind(b),
        None => query,
    }
    .fetch_all(&app.db)
    .await?;
    let points: Vec<Value> = points
        .into_iter()
        .map(|p| json!([p.t.timestamp(), p.avg, p.peak, p.read, p.sent]))
        .collect();
    Ok(Json(json!({ "bucket_s": bucket, "points": points })))
}

async fn server_history(
    State(app): State<App>,
    Path(id): Path<u32>,
    Query(r): Query<Range>,
) -> ApiResult {
    history(&app, SERVER_RAW, SERVER_SUMMARY, id, r.hours).await
}

async fn mount_history(
    State(app): State<App>,
    Path(id): Path<u32>,
    Query(r): Query<Range>,
) -> ApiResult {
    history(&app, MOUNT_RAW, MOUNT_SUMMARY, id, r.hours).await
}

#[derive(FromRow)]
struct SongRow {
    title: String,
    started_at: DateTime<Utc>,
    ended_at: Option<DateTime<Utc>>,
    listeners: Option<i64>,
}

/// Everything we know, as given to templates.
async fn report(State(app): State<App>) -> Result<Json<Report>, ApiError> {
    Ok(Json(Report::load(&app.db, None).await?))
}

async fn songs(State(app): State<App>, Path(id): Path<u32>) -> ApiResult {
    let rows: Vec<SongRow> = sqlx::query_as(
        "SELECT title, started_at, ended_at, listeners FROM song_history
         WHERE mount_id = ? ORDER BY started_at DESC, id DESC LIMIT 100",
    )
    .bind(id)
    .fetch_all(&app.db)
    .await?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|s| {
            json!({
                "title": s.title, "start": s.started_at.timestamp(),
                "end": s.ended_at.map(|t| t.timestamp()), "listeners": s.listeners,
            })
        })
        .collect();
    Ok(Json(json!(rows)))
}

#[derive(Deserialize)]
struct ListenerSearch {
    /// Address or range such as 192.0.2.0/24. Empty shows everyone.
    #[serde(default)]
    ip: String,
    #[serde(default)]
    online: bool,
}

#[derive(FromRow)]
struct SessionRow {
    server: String,
    mount: String,
    client_id: u64,
    ip: String,
    user_agent: String,
    referer: String,
    username: String,
    lag: Option<i64>,
    connected_at: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    disconnected_at: Option<DateTime<Utc>>,
}

async fn listeners(State(app): State<App>, Query(s): Query<ListenerSearch>) -> ApiResult {
    let (low, high) = ip_range(&s.ip)
        .ok_or_else(|| ApiError::Bad("enter an IP address or a range like 192.0.2.0/24".into()))?;
    let rows: Vec<SessionRow> = sqlx::query_as(
        "SELECT v.name AS server, m.mount, l.client_id, CAST(l.ip AS CHAR) AS ip, l.user_agent,
                l.referer, l.username, l.lag, l.connected_at, l.last_seen, l.disconnected_at
         FROM listener_sessions l JOIN mounts m ON m.id = l.mount_id
         JOIN servers v ON v.id = m.server_id
         WHERE l.ip BETWEEN CAST(? AS INET6) AND CAST(? AS INET6)
           AND (NOT ? OR l.disconnected_at IS NULL)
         ORDER BY l.connected_at DESC, l.id DESC LIMIT 500",
    )
    .bind(low.to_string())
    .bind(high.to_string())
    .bind(s.online)
    .fetch_all(&app.db)
    .await?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let ip = plain_ip(r.ip);
            json!({
                "server": r.server, "mount": r.mount, "client_id": r.client_id, "ip": ip,
                "user_agent": r.user_agent, "referer": r.referer, "username": r.username, "lag": r.lag,
                "connected": r.connected_at.timestamp(), "last_seen": r.last_seen.timestamp(),
                "disconnected": r.disconnected_at.map(|t| t.timestamp()),
            })
        })
        .collect();
    Ok(Json(json!(rows)))
}

/// First and last address of "a.b.c.d", "x::y", either with /bits, or "" for all.
fn ip_range(text: &str) -> Option<(Ipv6Addr, Ipv6Addr)> {
    let text = text.trim();
    if text.is_empty() {
        return Some((Ipv6Addr::from(0u128), Ipv6Addr::from(u128::MAX)));
    }
    let (address, bits) = match text.split_once('/') {
        Some((a, b)) => (a, Some(b.parse::<u32>().ok()?)),
        None => (text, None),
    };
    // IPv4 is stored as ::ffff:a.b.c.d, so its prefix starts 96 bits in.
    let (address, bits) = match address.parse::<IpAddr>().ok()? {
        IpAddr::V4(a) if bits.unwrap_or(32) <= 32 => (a.to_ipv6_mapped(), 96 + bits.unwrap_or(32)),
        IpAddr::V6(a) if bits.unwrap_or(128) <= 128 => (a, bits.unwrap_or(128)),
        _ => return None,
    };
    let host = u128::MAX.checked_shr(bits).unwrap_or(0);
    let n = u128::from(address);
    Some(((n & !host).into(), (n | host).into()))
}

async fn rules(State(app): State<App>) -> ApiResult {
    let servers = db::enabled_servers(&app.db).await?;
    let applied: Vec<(u32, String, String)> =
        sqlx::query_as("SELECT server_id, kind, address FROM ip_rules_applied")
            .fetch_all(&app.db)
            .await?;
    let errors: HashMap<u32, Option<String>> =
        db::server_statuses(&app.db).await?.into_iter().map(|s| (s.id, s.rules_error)).collect();
    let rows: Vec<Value> = access::list(&app.db)
        .await?
        .into_iter()
        .map(|r| {
            let state: Vec<Value> = servers
                .iter()
                .filter(|s| r.server_id.is_none_or(|id| id == s.id))
                .map(|s| {
                    let active = applied
                        .iter()
                        .any(|(id, kind, a)| *id == s.id && *kind == r.kind && *a == r.address);
                    let problem = access::limitation(s, &r.kind)
                        .map(str::to_string)
                        .or_else(|| errors.get(&s.id).cloned().flatten());
                    json!({ "server": s.name, "active": active, "problem": problem })
                })
                .collect();
            json!({
                "id": r.id, "kind": r.kind, "address": r.address, "note": r.note,
                "server_id": r.server_id, "created": r.created_at.timestamp(), "state": state,
            })
        })
        .collect();
    Ok(Json(json!(rows)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewRule {
    kind: String,
    address: String,
    server_id: Option<u32>,
    #[serde(default)]
    note: String,
}

async fn add_rule(State(app): State<App>, Json(r): Json<NewRule>) -> ApiResult {
    let id = access::add(&app.db, &r.kind, &r.address, r.server_id, &r.note).await.map_err(bad)?;
    app.updates.send_modify(|n| *n += 1);
    Ok(Json(json!({ "id": id })))
}

async fn remove_rule(State(app): State<App>, Path(id): Path<u32>) -> ApiResult {
    access::remove(&app.db, id).await.map_err(bad)?;
    app.updates.send_modify(|n| *n += 1);
    Ok(Json(json!({ "ok": true })))
}

async fn uploads(State(app): State<App>) -> ApiResult {
    let rows: Vec<Value> = publish::list(&app.db)
        .await?
        .into_iter()
        .map(|u| {
            json!({
                "id": u.id, "name": u.name, "kind": u.kind, "template": u.template,
                "method": if u.host.is_some() { &u.method } else { "local" },
                "target": u.target(), "interval_s": u.interval_s, "enabled": u.enabled,
                "last_ok": u.last_ok_at.map(|t| t.timestamp()), "error": u.last_error,
                "waiting": u.enabled && u.last_run_at.is_none(),
            })
        })
        .collect();
    Ok(Json(json!(rows)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadChange {
    enabled: Option<bool>,
    #[serde(default)]
    run_now: bool,
}

async fn change_upload(
    State(app): State<App>,
    Path(id): Path<u32>,
    Json(c): Json<UploadChange>,
) -> ApiResult {
    if let Some(enabled) = c.enabled {
        publish::set_enabled(&app.db, id, enabled).await?;
    }
    if c.run_now {
        publish::run_soon(&app.db, id).await?;
    }
    app.updates.send_modify(|n| *n += 1);
    Ok(Json(json!({ "ok": true })))
}

async fn preview(State(app): State<App>, Path(id): Path<u32>) -> Result<Response, ApiError> {
    let upload =
        publish::list(&app.db).await?.into_iter().find(|u| u.id == id).ok_or(ApiError::NotFound)?;
    let template = upload.template.ok_or(ApiError::NotFound)?;
    let text = app.publisher.render(&template, upload.server_id).await.map_err(bad)?;
    let kind = if template.ends_with(".html") { "text/html" } else { "text/plain" };
    // "sandbox" keeps the page away from this site's login and API.
    let policy = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src https: data:";
    Ok((
        [
            (header::CONTENT_TYPE, format!("{kind}; charset=utf-8")),
            (header::CONTENT_SECURITY_POLICY, policy.to_string()),
        ],
        text,
    )
        .into_response())
}

#[derive(FromRow, Serialize)]
struct EventRow {
    #[serde(serialize_with = "unix")]
    ts: DateTime<Utc>,
    server: Option<String>,
    kind: String,
    message: String,
}

fn unix<S: serde::Serializer>(t: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_i64(t.timestamp())
}

async fn events(State(app): State<App>) -> ApiResult {
    let rows: Vec<EventRow> = sqlx::query_as(
        "SELECT e.ts, s.name AS server, e.kind, e.message FROM events e
         LEFT JOIN servers s ON s.id = e.server_id ORDER BY e.ts DESC, e.id DESC LIMIT 200",
    )
    .fetch_all(&app.db)
    .await?;
    Ok(Json(json!(rows)))
}

#[derive(Deserialize)]
struct Since {
    #[serde(default)]
    since: u64,
}

/// Answers as soon as something changed since the given number, or after 25
/// seconds. The page calls this in a loop to stay current.
async fn wait(State(app): State<App>, Query(q): Query<Since>) -> Json<Value> {
    let mut updates = app.updates.subscribe();
    let changed = updates.wait_for(|n| *n != q.since);
    let _ = tokio::time::timeout(Duration::from_secs(25), changed).await;
    Json(json!({ "now": *app.updates.borrow() }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_ranges() {
        let r = |s| ip_range(s).map(|(a, b)| format!("{a} {b}"));
        assert_eq!(r("192.0.2.9").unwrap(), "::ffff:192.0.2.9 ::ffff:192.0.2.9");
        assert_eq!(r(" 192.0.2.9/24 ").unwrap(), "::ffff:192.0.2.0 ::ffff:192.0.2.255");
        assert_eq!(r("2001:db8::5/64").unwrap(), "2001:db8:: 2001:db8::ffff:ffff:ffff:ffff");
        assert_eq!(r("0.0.0.0/0").unwrap(), "::ffff:0.0.0.0 ::ffff:255.255.255.255");
        assert_eq!(ip_range("::/0"), ip_range(""));
        for bad in ["x", "1.2.3", "1.2.3.4/33", "::1/129", "1.2.3.4/"] {
            assert_eq!(ip_range(bad), None, "{bad}");
        }
    }
}
