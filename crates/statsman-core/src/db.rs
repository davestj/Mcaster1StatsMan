//! Database connection, schema setup, and the stored list of servers.

use crate::config::Database;
use crate::crypto::Vault;
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions};
use sqlx::{AssertSqlSafe, ConnectOptions, Connection, FromRow, MySqlPool};
use std::time::Duration;

pub const MIN_INTERVAL_S: u32 = 10;
pub const MAX_INTERVAL_S: u32 = 3600;

/// What the collector needs to poll one server.
#[derive(Clone, PartialEq, FromRow)]
pub struct Server {
    pub id: u32,
    pub name: String,
    pub base_url: String,
    pub poll_interval_s: u32,
    pub admin_user: Option<String>,
    pub admin_password_enc: Option<Vec<u8>>,
}

#[derive(Debug, FromRow)]
pub struct ServerStatus {
    pub id: u32,
    pub name: String,
    pub base_url: String,
    pub enabled: bool,
    pub poll_interval_s: u32,
    pub admin_user: Option<String>,
    pub last_ok_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub listeners: Option<i64>,
    pub live_mounts: i64,
}

fn options(config: &Database) -> MySqlConnectOptions {
    let options = MySqlConnectOptions::new()
        .host(&config.host)
        .port(config.port)
        .username(&config.user)
        .password(&config.password);
    match &config.socket {
        Some(path) => options.socket(path),
        None => options,
    }
}

pub async fn connect(config: &Database) -> Result<MySqlPool> {
    MySqlPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(options(config).database(&config.name))
        .await
        .with_context(|| format!("cannot open database {config:?}"))
}

/// Opens the database and brings its tables up to date.
pub async fn open(config: &Database) -> Result<MySqlPool> {
    let pool = connect(config).await?;
    sqlx::migrate!("../../migrations").run(&pool).await.context("cannot update the tables")?;
    Ok(pool)
}

/// Creates the database if needed and brings its tables up to date.
pub async fn setup(config: &Database) -> Result<MySqlPool> {
    let mut conn = options(config)
        .connect()
        .await
        .with_context(|| format!("cannot connect to MariaDB as {config:?}"))?;
    // Config::load only lets letters, digits and _ through in the name.
    let sql = format!("CREATE DATABASE IF NOT EXISTS `{}` CHARACTER SET utf8mb4", config.name);
    sqlx::query(AssertSqlSafe(sql)).execute(&mut conn).await?;
    // The server may hang up first, which close() reports as an error.
    let _ = conn.close().await;
    open(config).await
}

pub async fn enabled_servers(db: &MySqlPool) -> sqlx::Result<Vec<Server>> {
    sqlx::query_as(
        "SELECT id, name, base_url, poll_interval_s, admin_user, admin_password_enc
         FROM servers WHERE enabled AND server_type = 'dnas' ORDER BY id",
    )
    .fetch_all(db)
    .await
}

pub async fn server_statuses(db: &MySqlPool) -> sqlx::Result<Vec<ServerStatus>> {
    sqlx::query_as(
        "SELECT s.id, s.name, s.base_url, s.enabled, s.poll_interval_s, s.admin_user,
                s.last_ok_at, s.last_error,
                (SELECT listeners FROM server_samples x WHERE x.server_id = s.id
                 ORDER BY ts DESC LIMIT 1) AS listeners,
                (SELECT COUNT(*) FROM mounts m WHERE m.server_id = s.id AND m.is_live)
                 AS live_mounts
         FROM servers s ORDER BY s.id",
    )
    .fetch_all(db)
    .await
}

pub async fn add_server(
    db: &MySqlPool,
    vault: &Vault,
    name: &str,
    base_url: &str,
    interval_s: u32,
    admin: Option<(&str, &str)>,
) -> Result<u32> {
    ensure!(!name.trim().is_empty(), "server name is empty");
    check_interval(interval_s)?;
    let sealed = admin.map(|(_, password)| vault.encrypt(password, base_url)).transpose()?;
    let done = sqlx::query(
        "INSERT INTO servers (name, base_url, poll_interval_s, admin_user, admin_password_enc)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(name.trim())
    .bind(base_url)
    .bind(interval_s)
    .bind(admin.map(|(user, _)| user))
    .bind(sealed)
    .execute(db)
    .await;
    match done {
        Ok(done) => Ok(done.last_insert_id() as u32),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            bail!("a server with that name or URL already exists")
        }
        Err(e) => Err(e.into()),
    }
}

/// Finds a server by its name, or by its id number.
pub async fn find_server(db: &MySqlPool, name_or_id: &str) -> Result<Server> {
    sqlx::query_as(
        "SELECT id, name, base_url, poll_interval_s, admin_user, admin_password_enc
         FROM servers WHERE name = ? OR id = ? ORDER BY name = ? DESC LIMIT 1",
    )
    .bind(name_or_id)
    .bind(name_or_id.parse::<u32>().ok())
    .bind(name_or_id)
    .fetch_optional(db)
    .await?
    .with_context(|| format!("no server called {name_or_id}"))
}

pub async fn server_by_id(db: &MySqlPool, id: u32) -> sqlx::Result<Option<Server>> {
    sqlx::query_as(
        "SELECT id, name, base_url, poll_interval_s, admin_user, admin_password_enc
         FROM servers WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(db)
    .await
}

pub async fn set_enabled(db: &MySqlPool, id: u32, enabled: bool) -> Result<()> {
    sqlx::query("UPDATE servers SET enabled = ? WHERE id = ?")
        .bind(enabled)
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

pub async fn set_interval(db: &MySqlPool, id: u32, interval_s: u32) -> Result<()> {
    check_interval(interval_s)?;
    sqlx::query("UPDATE servers SET poll_interval_s = ? WHERE id = ?")
        .bind(interval_s)
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

fn check_interval(interval_s: u32) -> Result<()> {
    ensure!(
        (MIN_INTERVAL_S..=MAX_INTERVAL_S).contains(&interval_s),
        "poll interval must be {MIN_INTERVAL_S} to {MAX_INTERVAL_S} seconds"
    );
    Ok(())
}

pub async fn set_admin(
    db: &MySqlPool,
    vault: &Vault,
    server: &Server,
    user: &str,
    password: &str,
) -> Result<()> {
    sqlx::query("UPDATE servers SET admin_user = ?, admin_password_enc = ? WHERE id = ?")
        .bind(user)
        .bind(vault.encrypt(password, &server.base_url)?)
        .bind(server.id)
        .execute(db)
        .await?;
    Ok(())
}

pub async fn collector_running(db: &MySqlPool) -> sqlx::Result<bool> {
    let state: Option<String> =
        sqlx::query_scalar("SELECT value FROM settings WHERE name = 'collector_state'")
            .fetch_optional(db)
            .await?;
    Ok(state.as_deref() != Some("stopped"))
}

pub async fn set_collector_running(db: &MySqlPool, running: bool) -> sqlx::Result<()> {
    sqlx::query("REPLACE INTO settings (name, value) VALUES ('collector_state', ?)")
        .bind(if running { "running" } else { "stopped" })
        .execute(db)
        .await?;
    Ok(())
}
