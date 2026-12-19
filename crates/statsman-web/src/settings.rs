//! The settings screen: settings file, history limits, web logins, uploads.
//! SPOI: every web user can use all of this (see SPOI.md).

use crate::api::{ApiError, ApiResult, bad};
use crate::{App, auth, tls};
use axum::Json;
use axum::extract::{Path, State};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use statsman_core::config::{Config, Web};
use statsman_core::publish::{self, NewUpload};
use statsman_core::{db, maintenance};
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    database: DatabaseForm,
    web: WebForm,
    ssh_config: String,
    raw_days: i64,
    five_minute_days: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DatabaseForm {
    host: String,
    port: u16,
    /// Used instead of host and port when not empty.
    socket: String,
    user: String,
    /// Only sent by the page, and only when changed. Never sent to it.
    #[serde(default, skip_serializing)]
    password: Option<String>,
    #[serde(default)]
    has_password: bool,
    name: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebForm {
    enabled: bool,
    /// Reachable from other computers.
    remote: bool,
    port: u16,
    names: Vec<String>,
    cert: String,
    key: String,
}

fn path(text: &str) -> Option<PathBuf> {
    Some(text.trim()).filter(|t| !t.is_empty()).map(PathBuf::from)
}

fn text(path: &Option<PathBuf>) -> String {
    path.as_ref().map(|p| p.display().to_string()).unwrap_or_default()
}

pub async fn get(State(app): State<App>) -> ApiResult {
    let config = Config::load(&app.config_path)?;
    let (d, w) = (&config.database, &config.web);
    let days = |name, default| {
        let db = app.db.clone();
        async move { db::setting(&db, name).await.map(|v| v.unwrap_or(default)) }
    };
    let settings = Settings {
        database: DatabaseForm {
            host: d.host.clone(),
            port: d.port,
            socket: text(&d.socket),
            user: d.user.clone(),
            password: None,
            has_password: !d.password.is_empty(),
            name: d.name.clone(),
        },
        web: WebForm {
            enabled: w.enabled,
            remote: !w.listen.ip().is_loopback(),
            port: w.listen.port(),
            names: w.names.clone(),
            cert: text(&w.cert),
            key: text(&w.key),
        },
        ssh_config: text(&config.ssh_config),
        raw_days: days("raw_days", maintenance::RAW_DAYS).await?,
        five_minute_days: days("five_minute_days", maintenance::FIVE_MINUTE_DAYS).await?,
    };
    Ok(Json(json!({ "file": app.config_path, "settings": settings })))
}

/// Saves everything, after making sure StatsMan can still start with it.
pub async fn put(State(app): State<App>, Json(s): Json<Settings>) -> ApiResult {
    for days in [s.raw_days, s.five_minute_days] {
        if !(1..=3650).contains(&days) {
            return Err(ApiError::Bad("keep history for 1 to 3650 days".into()));
        }
    }
    let old = Config::load(&app.config_path)?;
    let mut new = old.clone();
    let d = s.database;
    new.database.host = d.host.trim().into();
    new.database.port = d.port;
    new.database.socket = path(&d.socket);
    new.database.user = d.user.trim().into();
    new.database.name = d.name.trim().into();
    if let Some(password) = d.password {
        new.database.password = password;
    }
    new.web = Web {
        enabled: s.web.enabled,
        listen: listen_address(&old.web, s.web.remote, s.web.port),
        names: s.web.names.iter().map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).collect(),
        cert: path(&s.web.cert),
        key: path(&s.web.key),
    };
    new.ssh_config = path(&s.ssh_config);
    new.validate().map_err(bad)?;

    if let (Some(cert), Some(key)) = (&new.web.cert, &new.web.key) {
        tls::check(cert, key).await.map_err(|e| ApiError::Bad(format!("{e:#}")))?;
    }
    if new.web.enabled && new.web.listen.port() != old.web.listen.port() {
        std::net::TcpListener::bind(new.web.listen)
            .map_err(|e| ApiError::Bad(format!("cannot use port {}: {e}", s.web.port)))?;
    }
    // Compare as saved text, so every field counts, also ones added later.
    let changed = |a: &Config, b: &Config| anyhow::Ok(a.to_text()? != b.to_text()?);
    let restart = changed(&old, &new)?;
    let moved = {
        let mut same_web = new.clone();
        same_web.web = old.web.clone();
        same_web.ssh_config = old.ssh_config.clone();
        changed(&old, &same_web)?
    };
    if moved {
        // Creates the database and tables, so the restart will find them.
        let pool = db::setup(&new.database)
            .await
            .map_err(|e| ApiError::Bad(format!("the new database settings don't work: {e:#}")))?;
        db::set_setting(&pool, "raw_days", s.raw_days).await?;
        db::set_setting(&pool, "five_minute_days", s.five_minute_days).await?;
        pool.close().await;
    }
    db::set_setting(&app.db, "raw_days", s.raw_days).await?;
    db::set_setting(&app.db, "five_minute_days", s.five_minute_days).await?;
    if restart {
        new.save(&app.config_path)?;
    }
    Ok(Json(json!({ "restart": restart })))
}

/// Keeps a hand-written address if it already fits the choice made.
fn listen_address(old: &Web, remote: bool, port: u16) -> SocketAddr {
    if old.listen.ip().is_loopback() != remote {
        return SocketAddr::new(old.listen.ip(), port);
    }
    let ip = if remote { [0, 0, 0, 0] } else { [127, 0, 0, 1] };
    SocketAddr::from((ip, port))
}

#[derive(Deserialize)]
pub struct Empty {}

pub async fn restart(State(app): State<App>, Json(Empty {}): Json<Empty>) -> ApiResult {
    db::request_restart(&app.db).await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn users(State(app): State<App>) -> ApiResult {
    let names: Vec<String> = sqlx::query_scalar("SELECT username FROM web_users ORDER BY username")
        .fetch_all(&app.db)
        .await?;
    Ok(Json(json!(names)))
}

#[derive(Deserialize)]
pub struct User {
    name: String,
    password: String,
}

pub async fn set_user(State(app): State<App>, Json(u): Json<User>) -> ApiResult {
    auth::set_user(&app.db, &u.name, &u.password).await.map_err(bad)?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn remove_user(State(app): State<App>, Path(name): Path<String>) -> ApiResult {
    auth::remove_user(&app.db, &name).await.map_err(bad)?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn templates(State(app): State<App>) -> Json<Value> {
    let list: Vec<Value> = app
        .publisher
        .templates()
        .list()
        .into_iter()
        .map(|(name, purpose, _)| json!({ "name": name, "purpose": purpose }))
        .collect();
    Json(json!(list))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upload {
    name: String,
    /// Missing for a database backup.
    template: Option<String>,
    server_id: Option<u32>,
    method: String,
    target: String,
    interval_s: u32,
}

pub async fn add_upload(State(app): State<App>, Json(u): Json<Upload>) -> ApiResult {
    if !["sftp", "scp"].contains(&u.method.as_str()) {
        return Err(ApiError::Bad("choose sftp or scp".into()));
    }
    let new = NewUpload {
        name: &u.name,
        template: u.template.as_deref(),
        server_id: u.server_id,
        method: &u.method,
        target: u.target.trim(),
        interval_s: u.interval_s,
    };
    publish::add(&app.db, &app.publisher.templates(), new).await.map_err(bad)?;
    app.updates.send_modify(|n| *n += 1);
    Ok(Json(json!({ "ok": true })))
}

pub async fn remove_upload(State(app): State<App>, Path(id): Path<u32>) -> ApiResult {
    publish::remove(&app.db, id).await?;
    Ok(Json(json!({ "ok": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listen_choice() {
        let web = |listen: &str| Web { listen: listen.parse().unwrap(), ..Default::default() };
        let pick = |old, remote| listen_address(&web(old), remote, 9000).to_string();
        assert_eq!(pick("127.0.0.1:8943", false), "127.0.0.1:9000");
        assert_eq!(pick("127.0.0.1:8943", true), "0.0.0.0:9000");
        assert_eq!(pick("0.0.0.0:8943", false), "127.0.0.1:9000");
        assert_eq!(pick("192.168.1.5:8943", true), "192.168.1.5:9000");
    }
}
