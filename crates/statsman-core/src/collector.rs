//! Polls every enabled server on its own schedule and stores the results.

use crate::crypto::Vault;
use crate::db::{self, Server, ServerType};
use crate::dnas::{Client, Listener, Login, Mount, MountInfo, Status};
use crate::maintenance;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use sqlx::pool::PoolConnection;
use sqlx::{MySql, MySqlConnection, MySqlPool, QueryBuilder};
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};

/// How often to look for Start/Stop and server list changes.
const RELOAD: Duration = Duration::from_secs(2);
/// Different mounts remembered for one server.
const MAX_KNOWN_MOUNTS: usize = 5000;
const MAINTENANCE: Duration = Duration::from_secs(60);
/// Limit for fetching all listener lists of one server.
const AUDIENCE_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Clone)]
pub struct Collector {
    pub db: MySqlPool,
    pub vault: Vault,
    pub client: Client,
    /// Goes up whenever there is something new to show.
    pub updates: watch::Sender<u64>,
}

/// What we remember about a server between polls.
#[derive(Clone, Default)]
pub struct State {
    server_start: Option<DateTime<Utc>>,
    down: bool,
    listener_error: Option<String>,
    last: Option<Status>,
    mounts: HashMap<String, MountState>,
}

#[derive(Clone, Default)]
struct MountState {
    id: u32,
    live: bool,
    info: Option<MountInfo>,
    last: Option<Mount>,
    song: Option<Song>,
}

#[derive(Clone)]
struct Song {
    id: u64,
    title: String,
    started: DateTime<Utc>,
}

#[derive(Debug)]
pub enum Outcome {
    Up { listeners: i64, live_mounts: usize, sessions: usize },
    Down(String),
}

/// Only one collector may write to a database at a time, otherwise every
/// sample would be stored twice. MariaDB drops the lock if we crash.
pub struct Lock(PoolConnection<MySql>);

impl Lock {
    pub async fn acquire(db: &MySqlPool) -> Result<Self> {
        Self::try_acquire(db)
            .await?
            .context("another StatsMan collector is already running on this database")
    }

    /// None means another collector has it.
    pub async fn try_acquire(db: &MySqlPool) -> Result<Option<Self>> {
        let mut conn = db.acquire().await?;
        let got: Option<i64> =
            sqlx::query_scalar("SELECT GET_LOCK(CONCAT(DATABASE(), '.collector'), 0)")
                .fetch_one(&mut *conn)
                .await?;
        Ok((got == Some(1)).then(|| Self(conn)))
    }

    async fn still_held(&mut self) -> bool {
        sqlx::query_scalar::<_, Option<i64>>(
            "SELECT IS_USED_LOCK(CONCAT(DATABASE(), '.collector')) = CONNECTION_ID()",
        )
        .fetch_one(&mut *self.0)
        .await
        .is_ok_and(|held| held == Some(1))
    }

    /// Closes the connection, which releases the lock.
    pub async fn release(self) {
        let _ = self.0.close().await;
    }
}

impl Collector {
    /// Runs until `shutdown` completes.
    pub async fn run(&self, shutdown: impl Future<Output = ()>) -> Result<()> {
        let lock = Lock::acquire(&self.db).await?;
        self.run_with(lock, shutdown).await
    }

    pub async fn run_with(&self, mut lock: Lock, shutdown: impl Future<Output = ()>) -> Result<()> {
        let mut tasks: HashMap<u32, (Server, JoinHandle<()>)> = HashMap::new();
        let mut was_running = None;
        let mut trouble = false;
        let db = self.db.clone();
        let maintenance = tokio::spawn(async move {
            let mut timer = tokio::time::interval(MAINTENANCE);
            timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                timer.tick().await;
                if let Err(e) = maintenance::run(&db, Utc::now()).await {
                    warn!("history summary failed, will retry: {e:#}");
                }
            }
        });
        tokio::pin!(shutdown);
        loop {
            match self.check_database(&mut lock).await {
                Ok((running, wanted)) => {
                    if std::mem::take(&mut trouble) {
                        info!("database is back");
                    }
                    if was_running != Some(running) {
                        info!("collector {}", if running { "started" } else { "stopped" });
                        was_running = Some(running);
                        self.updates.send_modify(|n| *n += 1);
                    }
                    self.reconcile(&mut tasks, wanted);
                }
                // Say it once, not every two seconds.
                Err(e) if !trouble => {
                    warn!("database problem, retrying: {e:#}");
                    trouble = true;
                }
                Err(_) => {}
            }
            tokio::select! {
                _ = &mut shutdown => break,
                _ = tokio::time::sleep(RELOAD) => {}
            }
        }
        maintenance.abort();
        let _ = maintenance.await;
        for (_, task) in tasks.into_values() {
            task.abort();
            let _ = task.await;
        }
        lock.release().await;
        info!("collector shut down");
        Ok(())
    }

    /// Makes sure we still hold the lock, then reads what should be running.
    async fn check_database(&self, lock: &mut Lock) -> Result<(bool, Vec<Server>)> {
        if !lock.still_held().await {
            *lock = Lock::acquire(&self.db).await?;
        }
        let running = db::collector_running(&self.db).await?;
        let servers = if running { db::enabled_servers(&self.db).await? } else { Vec::new() };
        Ok((running, servers))
    }

    fn reconcile(&self, tasks: &mut HashMap<u32, (Server, JoinHandle<()>)>, wanted: Vec<Server>) {
        tasks.retain(|_, (server, task)| {
            let keep = wanted.contains(server) && !task.is_finished();
            if !keep {
                info!(server = server.name, "polling stopped");
                task.abort();
            }
            keep
        });
        for server in wanted {
            tasks.entry(server.id).or_insert_with(|| {
                info!(server = server.name, every_s = server.poll_interval_s, "polling started");
                let this = self.clone();
                (server.clone(), tokio::spawn(async move { this.poll_forever(server).await }))
            });
        }
    }

    async fn poll_forever(&self, server: Server) {
        let seconds = server.poll_interval_s.max(db::MIN_INTERVAL_S);
        let mut timer = tokio::time::interval(Duration::from_secs(seconds.into()));
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut state = None;
        // Log changes, not every poll: this runs for months.
        let mut was_up = None;
        loop {
            timer.tick().await;
            if state.is_none() {
                match State::load(&self.db, server.id).await {
                    Ok(loaded) => state = Some(loaded),
                    Err(e) => {
                        warn!(server = server.name, "cannot load state: {e:#}");
                        continue;
                    }
                }
            }
            let Some(state) = &mut state else { continue };
            match self.poll(&server, state).await {
                Ok(Outcome::Up { listeners, live_mounts, sessions }) => {
                    if was_up.replace(true) != Some(true) {
                        info!(server = server.name, listeners, live_mounts, "server is up");
                    }
                    debug!(server = server.name, listeners, live_mounts, sessions, "saved");
                }
                Ok(Outcome::Down(error)) => {
                    if was_up.replace(false) != Some(false) {
                        warn!(server = server.name, "server is down: {error}");
                    }
                }
                Err(e) => warn!(server = server.name, "sample not saved: {e:#}"),
            }
            self.updates.send_modify(|n| *n += 1);
        }
    }

    /// One poll: all network work first, then one database transaction.
    /// `state` only changes if the transaction was saved.
    pub async fn poll(&self, server: &Server, state: &mut State) -> Result<Outcome> {
        let login = server.login(&self.vault);
        let known = login.as_ref().ok().and_then(Option::as_ref);
        let fetched = self.client.status(server.server_type, &server.base_url, known).await;
        let now = Utc::now();
        let mut next = state.clone();
        let (status, elapsed) = match fetched {
            Ok(ok) => ok,
            Err(e) => {
                let error = format!("{e:#}");
                let mut tx = self.db.begin().await?;
                save_down(&mut tx, server.id, &mut next, now, &error).await?;
                tx.commit().await?;
                *state = next;
                return Ok(Outcome::Down(error));
            }
        };
        let (audience, listener_error) =
            tokio::time::timeout(AUDIENCE_TIMEOUT, self.fetch_audience(server, login, &status))
                .await
                .unwrap_or_else(|_| (HashMap::new(), Some("listener details: too slow".into())));

        let mut tx = self.db.begin().await?;
        save_server(&mut tx, server.id, &mut next, &status, now, elapsed).await?;
        save_mounts(&mut tx, server.id, &mut next, &status, now).await?;
        let mut sessions = 0;
        for (mount, listeners) in &audience {
            if let Some(m) = next.mounts.get(mount) {
                save_sessions(&mut tx, m.id, listeners, now).await?;
                sessions += listeners.len();
            }
        }
        if listener_error != next.listener_error {
            if let Some(error) = &listener_error {
                event(&mut tx, server.id, now, "listener_error", error).await?;
            }
            next.listener_error = listener_error;
        }
        next.last = Some(status);
        tx.commit().await?;
        *state = next;
        let last = state.last.as_ref();
        Ok(Outcome::Up {
            listeners: last.and_then(|s| s.listeners).unwrap_or(0),
            live_mounts: last.map_or(0, |s| s.mounts.iter().filter(|m| m.live).count()),
            sessions,
        })
    }

    /// Who is listening, per mount. Empty without an admin login. Mounts we
    /// failed to ask about are left out so their sessions stay untouched.
    async fn fetch_audience(
        &self,
        server: &Server,
        login: Result<Option<Login>>,
        status: &Status,
    ) -> (HashMap<String, Vec<Listener>>, Option<String>) {
        let mut audience = HashMap::new();
        let login = match login {
            Ok(Some(login)) if server.server_type != ServerType::Steamcast => login,
            Ok(_) => return (audience, None),
            Err(e) => return (audience, Some(format!("{e:#}"))),
        };
        for m in &status.mounts {
            let name = &m.info.mount;
            if !m.live || m.listeners.unwrap_or(0) == 0 {
                audience.insert(name.clone(), Vec::new());
                continue;
            }
            match self.client.listeners(server, name, &login).await {
                Ok(list) => {
                    audience.insert(name.clone(), list);
                }
                // The other mounts would most likely fail the same way.
                Err(e) => return (audience, Some(format!("listener details: {e:#}"))),
            }
        }
        (audience, None)
    }
}

impl State {
    pub async fn load(db: &MySqlPool, server_id: u32) -> Result<Self> {
        let (server_start, last_error): (Option<DateTime<Utc>>, Option<String>) =
            sqlx::query_as("SELECT server_start, last_error FROM servers WHERE id = ?")
                .bind(server_id)
                .fetch_optional(db)
                .await?
                .context("server was removed")?;
        let mut state = Self { server_start, down: last_error.is_some(), ..Default::default() };

        let mounts: Vec<(u32, String, bool)> =
            sqlx::query_as("SELECT id, mount, is_live FROM mounts WHERE server_id = ?")
                .bind(server_id)
                .fetch_all(db)
                .await?;
        let songs: Vec<(u32, u64, String, DateTime<Utc>)> = sqlx::query_as(
            "SELECT s.mount_id, s.id, s.title, s.started_at FROM song_history s
             JOIN mounts m ON m.id = s.mount_id
             WHERE m.server_id = ? AND s.ended_at IS NULL",
        )
        .bind(server_id)
        .fetch_all(db)
        .await?;
        let mut songs: HashMap<u32, Song> = songs
            .into_iter()
            .map(|(mount, id, title, started)| (mount, Song { id, title, started }))
            .collect();
        for (id, mount, live) in mounts {
            let song = songs.remove(&id);
            state.mounts.insert(mount, MountState { id, live, song, ..Default::default() });
        }
        Ok(state)
    }
}

/// Change in a counter. After a reset the new value is the whole change.
fn delta(now: Option<i64>, before: Option<i64>, reset: bool) -> Option<i64> {
    let (now, before) = (now?, before?);
    Some(if reset || now < before { now } else { now - before })
}

/// Shortens text to fit its column; strict mode rejects longer values.
fn clip(s: &str, max_chars: usize) -> &str {
    s.char_indices().nth(max_chars).map_or(s, |(end, _)| &s[..end])
}

async fn event(
    tx: &mut MySqlConnection,
    server_id: u32,
    now: DateTime<Utc>,
    kind: &str,
    message: &str,
) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO events (server_id, ts, kind, message) VALUES (?, ?, ?, ?)")
        .bind(server_id)
        .bind(now)
        .bind(kind)
        .bind(clip(message, 500))
        .execute(tx)
        .await?;
    Ok(())
}

async fn save_down(
    tx: &mut MySqlConnection,
    id: u32,
    state: &mut State,
    now: DateTime<Utc>,
    error: &str,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE servers SET last_poll_at = ?, last_error = ? WHERE id = ?")
        .bind(now)
        .bind(clip(error, 500))
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO server_samples (server_id, ts, up) VALUES (?, ?, FALSE)")
        .bind(id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    if !state.down {
        event(tx, id, now, "down", error).await?;
        state.down = true;
    }
    Ok(())
}

async fn save_server(
    tx: &mut MySqlConnection,
    id: u32,
    state: &mut State,
    s: &Status,
    now: DateTime<Utc>,
    elapsed: Duration,
) -> sqlx::Result<()> {
    if state.down {
        event(tx, id, now, "up", "server is answering again").await?;
        state.down = false;
    }
    let restarted = state.server_start.is_some() && state.server_start != s.server_start;
    if restarted {
        event(tx, id, now, "restart", "server was restarted").await?;
        // Listener ids start over, so old sessions can no longer be matched.
        sqlx::query(
            "UPDATE listener_sessions l JOIN mounts m ON m.id = l.mount_id
             SET l.disconnected_at = l.last_seen
             WHERE m.server_id = ? AND l.disconnected_at IS NULL",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    state.server_start = s.server_start;
    sqlx::query(
        "UPDATE servers SET server_start = ?, build = ?, last_poll_at = ?, last_ok_at = ?,
         last_error = NULL WHERE id = ?",
    )
    .bind(s.server_start)
    .bind(clip(&s.build, 100))
    .bind(now)
    .bind(now)
    .bind(id)
    .execute(&mut *tx)
    .await?;

    sqlx::query("REPLACE INTO server_latest (server_id, ts, data) VALUES (?, ?, ?)")
        .bind(id)
        .bind(now)
        .bind(s.raw.to_string())
        .execute(&mut *tx)
        .await?;

    let change = |field: fn(&Status) -> Option<i64>| {
        delta(field(s), state.last.as_ref().and_then(field), restarted)
    };
    sqlx::query(
        "INSERT INTO server_samples (server_id, ts, up, response_ms, listeners, sources, clients,
           outgoing_kbps, connections_total, connections_delta, listener_conns_total,
           listener_conns_delta, kbytes_read_total, kbytes_read_delta, kbytes_sent_total,
           kbytes_sent_delta)
         VALUES (?, ?, TRUE, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(id)
    .bind(now)
    .bind(elapsed.as_millis() as u32)
    .bind(s.listeners)
    .bind(s.sources)
    .bind(s.clients)
    .bind(s.outgoing_kbps)
    .bind(s.connections)
    .bind(change(|s| s.connections))
    .bind(s.listener_connections)
    .bind(change(|s| s.listener_connections))
    .bind(s.kbytes_read)
    .bind(change(|s| s.kbytes_read))
    .bind(s.kbytes_sent)
    .bind(change(|s| s.kbytes_sent))
    .execute(&mut *tx)
    .await?;
    Ok(())
}

async fn save_mounts(
    tx: &mut MySqlConnection,
    server_id: u32,
    state: &mut State,
    status: &Status,
    now: DateTime<Utc>,
) -> sqlx::Result<()> {
    let mut rows: Vec<(u32, &Mount, Option<Mount>)> = Vec::new();
    let mut latest: Vec<(u32, &Mount)> = Vec::new();
    for m in &status.mounts {
        // Names that change on every poll would fill the database in time.
        if state.mounts.len() >= MAX_KNOWN_MOUNTS && !state.mounts.contains_key(&m.info.mount) {
            continue;
        }
        let ms = state.mounts.entry(m.info.mount.clone()).or_default();
        if ms.info.as_ref() != Some(&m.info) || ms.live != m.live {
            ms.id = upsert_mount(tx, server_id, &m.info, m.live).await?;
            ms.info = Some(m.info.clone());
            ms.live = m.live;
        }
        latest.push((ms.id, m));
        update_song(tx, ms, m, now).await?;
        if m.live {
            rows.push((ms.id, m, ms.last.replace(m.clone())));
        }
    }

    for chunk in latest.chunks(200) {
        let mut q = QueryBuilder::<MySql>::new("REPLACE INTO mount_latest (mount_id, ts, data) ");
        q.push_values(chunk, |mut row, (id, m)| {
            row.push_bind(*id).push_bind(now).push_bind(m.raw.to_string());
        });
        q.build().execute(&mut *tx).await?;
    }

    // Mounts the server no longer lists at all.
    let listed: HashSet<&str> = status.mounts.iter().map(|m| m.info.mount.as_str()).collect();
    for (name, ms) in &mut state.mounts {
        if listed.contains(name.as_str()) {
            continue;
        }
        if ms.live {
            sqlx::query("UPDATE mounts SET is_live = FALSE WHERE id = ?")
                .bind(ms.id)
                .execute(&mut *tx)
                .await?;
            ms.live = false;
        }
        end_song(tx, ms, now).await?;
        sqlx::query(
            "UPDATE listener_sessions SET disconnected_at = last_seen
             WHERE mount_id = ? AND disconnected_at IS NULL",
        )
        .bind(ms.id)
        .execute(&mut *tx)
        .await?;
    }

    for chunk in rows.chunks(1000) {
        let mut q = QueryBuilder::<MySql>::new(
            "INSERT INTO mount_samples (mount_id, ts, listeners, listener_peak, slow_listeners,
               incoming_bps, outgoing_kbps, listener_conns_total, listener_conns_delta,
               bytes_read_total, bytes_read_delta, bytes_sent_total, bytes_sent_delta) ",
        );
        q.push_values(chunk, |mut row, (id, m, before)| {
            let before = before.as_ref();
            // Byte counters belong to the stream and restart with it.
            let reset = before.is_some_and(|b| b.stream_start != m.stream_start);
            row.push_bind(*id)
                .push_bind(now)
                .push_bind(m.listeners)
                .push_bind(m.listener_peak)
                .push_bind(m.slow_listeners)
                .push_bind(m.incoming_bps)
                .push_bind(m.outgoing_kbps)
                .push_bind(m.listener_connections)
                .push_bind(delta(
                    m.listener_connections,
                    before.and_then(|b| b.listener_connections),
                    false,
                ))
                .push_bind(m.bytes_read)
                .push_bind(delta(m.bytes_read, before.and_then(|b| b.bytes_read), reset))
                .push_bind(m.bytes_sent)
                .push_bind(delta(m.bytes_sent, before.and_then(|b| b.bytes_sent), reset));
        });
        q.build().execute(&mut *tx).await?;
    }
    Ok(())
}

async fn upsert_mount(
    tx: &mut MySqlConnection,
    server_id: u32,
    m: &MountInfo,
    live: bool,
) -> sqlx::Result<u32> {
    sqlx::query(
        "INSERT INTO mounts (server_id, mount, is_live, is_public, mount_type, stream_name, description,
           genre, content_type, listen_url, bitrate_kbps, samplerate, channels, max_listeners, icy2)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE id = LAST_INSERT_ID(id), is_live = VALUES(is_live),
           is_public = VALUES(is_public),
           mount_type = VALUES(mount_type), stream_name = VALUES(stream_name),
           description = VALUES(description), genre = VALUES(genre),
           content_type = VALUES(content_type), listen_url = VALUES(listen_url),
           bitrate_kbps = VALUES(bitrate_kbps), samplerate = VALUES(samplerate),
           channels = VALUES(channels), max_listeners = VALUES(max_listeners),
           icy2 = VALUES(icy2)",
    )
    .bind(server_id)
    .bind(clip(&m.mount, 255))
    .bind(live)
    .bind(m.public)
    .bind(clip(&m.mount_type, 50))
    .bind(clip(&m.stream_name, 255))
    .bind(clip(&m.description, 500))
    .bind(clip(&m.genre, 255))
    .bind(clip(&m.content_type, 100))
    .bind(clip(&m.listen_url, 500))
    .bind(m.bitrate_kbps)
    .bind(m.samplerate)
    .bind(m.channels)
    .bind(m.max_listeners)
    .bind(&m.icy2)
    .execute(tx)
    .await
    .map(|done| done.last_insert_id() as u32)
}

async fn update_song(
    tx: &mut MySqlConnection,
    ms: &mut MountState,
    m: &Mount,
    now: DateTime<Utc>,
) -> sqlx::Result<()> {
    let title = if m.live { clip(&m.title, 500) } else { "" };
    if ms.song.as_ref().map_or("", |s| &s.title) == title {
        return Ok(());
    }
    // The server knows exactly when the title changed; use that if plausible.
    let previous = ms.song.as_ref().map(|s| s.started);
    let started =
        m.metadata_updated.filter(|t| *t <= now && previous.is_none_or(|p| *t > p)).unwrap_or(now);
    end_song(tx, ms, if title.is_empty() { now } else { started }).await?;
    if !title.is_empty() {
        let done = sqlx::query(
            "INSERT INTO song_history (mount_id, title, started_at, listeners) VALUES (?, ?, ?, ?)",
        )
        .bind(ms.id)
        .bind(title)
        .bind(started)
        .bind(m.listeners)
        .execute(tx)
        .await?;
        ms.song = Some(Song { id: done.last_insert_id(), title: title.to_string(), started });
    }
    Ok(())
}

async fn end_song(
    tx: &mut MySqlConnection,
    ms: &mut MountState,
    ended: DateTime<Utc>,
) -> sqlx::Result<()> {
    if let Some(song) = ms.song.take() {
        sqlx::query("UPDATE song_history SET ended_at = ? WHERE id = ?")
            .bind(ended)
            .bind(song.id)
            .execute(tx)
            .await?;
    }
    Ok(())
}

/// Brings stored sessions for one mount in line with who is connected now.
async fn save_sessions(
    tx: &mut MySqlConnection,
    mount_id: u32,
    listeners: &[Listener],
    now: DateTime<Utc>,
) -> sqlx::Result<()> {
    let open: Vec<(u64, u64, String)> = sqlx::query_as(
        "SELECT id, client_id, CAST(ip AS CHAR) FROM listener_sessions
         WHERE mount_id = ? AND disconnected_at IS NULL",
    )
    .bind(mount_id)
    .fetch_all(&mut *tx)
    .await?;
    let mut open: HashMap<(u64, String), u64> =
        open.into_iter().map(|(id, client, ip)| ((client, ip), id)).collect();

    for l in listeners {
        let ip = l.ip.to_string();
        if let Some(id) = open.remove(&(l.client_id, ip.clone())) {
            sqlx::query("UPDATE listener_sessions SET last_seen = ?, lag = ? WHERE id = ?")
                .bind(now)
                .bind(l.lag)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            continue;
        }
        let connected = chrono::Duration::try_seconds(l.connected_s.max(0))
            .and_then(|age| now.checked_sub_signed(age))
            .unwrap_or(now);
        sqlx::query(
            "INSERT INTO listener_sessions
               (mount_id, client_id, ip, user_agent, referer, username, lag, connected_at,
                last_seen)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(mount_id)
        .bind(l.client_id)
        .bind(ip)
        .bind(clip(&l.user_agent, 500))
        .bind(clip(&l.referer, 500))
        .bind(clip(&l.username, 255))
        .bind(l.lag)
        .bind(connected)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    for id in open.into_values() {
        sqlx::query("UPDATE listener_sessions SET disconnected_at = last_seen WHERE id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_handles_resets_and_gaps() {
        assert_eq!(delta(Some(15), Some(10), false), Some(5));
        assert_eq!(delta(Some(3), Some(10), false), Some(3));
        assert_eq!(delta(Some(15), Some(10), true), Some(15));
        assert_eq!(delta(Some(15), None, false), None);
        assert_eq!(delta(None, Some(1), false), None);
    }

    #[test]
    fn clip_respects_characters() {
        assert_eq!(clip("añb", 2), "añ");
        assert_eq!(clip("ab", 5), "ab");
    }
}
