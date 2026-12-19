//! Database connection, schema setup, and the stored list of servers.

use crate::config::Database;
use crate::crypto::Vault;
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions, MySqlSslMode};
use sqlx::{AssertSqlSafe, ConnectOptions, Connection, FromRow, MySqlPool};
use std::time::Duration;

pub const MIN_INTERVAL_S: u32 = 10;
pub const MAX_INTERVAL_S: u32 = 3600;

/// What the collector needs to poll one server.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServerType {
    Dnas,
    Icecast2,
    Shoutcast2,
    Steamcast,
}

impl ServerType {
    pub const ALL: [Self; 4] = [Self::Dnas, Self::Icecast2, Self::Shoutcast2, Self::Steamcast];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dnas => "dnas",
            Self::Icecast2 => "icecast2",
            Self::Shoutcast2 => "shoutcast2",
            Self::Steamcast => "steamcast",
        }
    }
}

// Read as text: sqlx does not accept MariaDB's ENUM columns for Rust enums.
impl TryFrom<String> for ServerType {
    type Error = String;

    fn try_from(name: String) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|t| t.as_str() == name)
            .ok_or_else(|| format!("unknown server type {name}"))
    }
}

#[derive(Clone, PartialEq, FromRow)]
pub struct Server {
    pub id: u32,
    pub name: String,
    #[sqlx(try_from = "String")]
    pub server_type: ServerType,
    pub base_url: String,
    pub poll_interval_s: u32,
    pub admin_user: Option<String>,
    pub admin_password_enc: Option<Vec<u8>>,
    pub ban_file: Option<String>,
}

impl Server {
    pub fn login(&self, vault: &Vault) -> Result<Option<(String, String)>> {
        let (Some(user), Some(sealed)) = (&self.admin_user, &self.admin_password_enc) else {
            return Ok(None);
        };
        Ok(Some((user.clone(), vault.decrypt(sealed, &self.base_url)?)))
    }
}

#[derive(Debug, FromRow)]
pub struct ServerStatus {
    pub id: u32,
    pub name: String,
    #[sqlx(try_from = "String")]
    pub server_type: ServerType,
    pub ban_file: Option<String>,
    pub rules_error: Option<String>,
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
    let remote = !["localhost", "127.0.0.1", "::1"].contains(&config.host.as_str());
    match &config.socket {
        Some(path) => options.socket(path),
        // Passwords and listener data must not cross a network in the clear.
        None if remote => options.ssl_mode(MySqlSslMode::Required),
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
        "SELECT id, name, server_type, base_url, poll_interval_s, admin_user, admin_password_enc, ban_file
         FROM servers WHERE enabled ORDER BY id",
    )
    .fetch_all(db)
    .await
}

pub async fn server_statuses(db: &MySqlPool) -> sqlx::Result<Vec<ServerStatus>> {
    sqlx::query_as(
        "SELECT s.id, s.name, s.server_type, s.ban_file, s.rules_error, s.base_url, s.enabled, s.poll_interval_s, s.admin_user,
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

pub struct NewServer<'a> {
    pub name: &'a str,
    pub server_type: ServerType,
    pub base_url: &'a str,
    pub interval_s: u32,
    pub admin: Option<(&'a str, &'a str)>,
}

pub async fn add_server(db: &MySqlPool, vault: &Vault, new: NewServer<'_>) -> Result<u32> {
    let NewServer { name, server_type, base_url, interval_s, admin } = new;
    ensure!(!name.trim().is_empty(), "server name is empty");
    check_interval(interval_s)?;
    let sealed = admin.map(|(_, password)| vault.encrypt(password, base_url)).transpose()?;
    let done = sqlx::query(
        "INSERT INTO servers
           (name, server_type, base_url, poll_interval_s, admin_user, admin_password_enc)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(name.trim())
    .bind(server_type.as_str())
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
        "SELECT id, name, server_type, base_url, poll_interval_s, admin_user, admin_password_enc, ban_file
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
        "SELECT id, name, server_type, base_url, poll_interval_s, admin_user, admin_password_enc, ban_file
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

/// Empty text means no ban file.
pub async fn set_ban_file(db: &MySqlPool, server: &Server, target: &str) -> Result<()> {
    let target = Some(target.trim()).filter(|t| !t.is_empty());
    if let Some(target) = target {
        ensure!(
            matches!(server.server_type, ServerType::Dnas | ServerType::Icecast2),
            "only Mcaster1DNAS and Icecast2 use a ban file"
        );
        crate::publish::check_ban_file(target)?;
    }
    if target == server.ban_file.as_deref() {
        return Ok(());
    }
    // A new file knows none of our bans yet.
    let mut tx = db.begin().await?;
    sqlx::query("DELETE FROM ip_rules_applied WHERE server_id = ? AND kind = 'ban'")
        .bind(server.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE servers SET ban_file = ?, rules_error = NULL WHERE id = ?")
        .bind(target)
        .bind(server.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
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

pub async fn setting(db: &MySqlPool, name: &str) -> sqlx::Result<Option<i64>> {
    let value: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE name = ?")
        .bind(name)
        .fetch_optional(db)
        .await?;
    Ok(value.and_then(|v| v.parse().ok()))
}

pub async fn set_setting(db: &MySqlPool, name: &str, value: i64) -> sqlx::Result<()> {
    sqlx::query("REPLACE INTO settings (name, value) VALUES (?, ?)")
        .bind(name)
        .bind(value.to_string())
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn text_setting(db: &MySqlPool, name: &str) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar("SELECT value FROM settings WHERE name = ?")
        .bind(name)
        .fetch_optional(db)
        .await
}

pub async fn set_text_setting(db: &MySqlPool, name: &str, value: &str) -> sqlx::Result<()> {
    let value: String = value.chars().take(255).collect();
    sqlx::query("REPLACE INTO settings (name, value) VALUES (?, ?)")
        .bind(name)
        .bind(value)
        .execute(db)
        .await
        .map(|_| ())
}

/// Goes up when someone asks StatsMan to restart. The app and the background
/// service both watch it, because either may be the one that has to restart.
pub async fn restart_count(db: &MySqlPool) -> sqlx::Result<i64> {
    Ok(setting(db, "restart_count").await?.unwrap_or(0))
}

pub async fn request_restart(db: &MySqlPool) -> sqlx::Result<()> {
    set_setting(db, "restart_count", restart_count(db).await? + 1).await
}

/// Deletes a server with everything collected from it, and the uploads, bans
/// and reserved slots that were only for this server.
pub async fn delete_server(db: &MySqlPool, id: u32) -> Result<()> {
    // Samples first and in batches: one huge delete would block collecting.
    for sql in [
        "DELETE FROM mount_samples WHERE mount_id IN
           (SELECT id FROM mounts WHERE server_id = ?) LIMIT 5000",
        "DELETE FROM server_samples WHERE server_id = ? LIMIT 5000",
    ] {
        while sqlx::query(sql).bind(id).execute(db).await?.rows_affected() == 5000 {}
    }
    let done = sqlx::query("DELETE FROM servers WHERE id = ?").bind(id).execute(db).await?;
    ensure!(done.rows_affected() == 1, "there is no such server");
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
