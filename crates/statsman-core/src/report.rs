//! Turns current stats into pages using templates.
//! Templates get everything we know except passwords.
//! SPOI: that includes listener IPs (see SPOI.md).

use crate::db::ServerType;
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Local, TimeDelta, Utc};
use minijinja::{AutoEscape, Environment, Error, ErrorKind};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, MySqlPool};
use std::fmt::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Templates that come with StatsMan: name, purpose, text.
pub const BUILT_IN: [(&str, &str, &str); 5] = [
    ("page.html", "stats page", include_str!("../templates/page.html")),
    ("full.html", "every field, session and event", include_str!("../templates/full.html")),
    (
        "widget.html",
        "small now-playing box for an iframe",
        include_str!("../templates/widget.html"),
    ),
    (
        "snippet.html",
        "bare table to include in your own page",
        include_str!("../templates/snippet.html"),
    ),
    ("stats.json", "everything, for your own scripts", include_str!("../templates/stats.json")),
];

#[derive(Serialize)]
pub struct Report {
    /// When this page was made (unix seconds, as all times here).
    updated: i64,
    version: &'static str,
    totals: Totals,
    servers: Vec<ServerView>,
    /// Live mounts, most listeners first, including ones marked private.
    mounts: Vec<MountView>,
    /// Mounts the server knows but nobody is streaming to.
    idle_mounts: Vec<MountView>,
    /// Everyone connected now, on all mounts.
    listeners: Vec<ListenerView>,
    /// The newest 500 sessions, including those still connected.
    sessions: Vec<ListenerView>,
    events: Vec<EventView>,
    /// Average listeners for each of the last 24 hours, oldest first.
    hours: Vec<Hour>,
}

#[derive(Serialize)]
struct Totals {
    listeners: i64,
    mounts: usize,
    servers: usize,
    servers_up: usize,
}

#[derive(Serialize)]
struct ServerView {
    id: u32,
    name: String,
    server_type: ServerType,
    url: String,
    build: String,
    /// When the server process started.
    started: Option<i64>,
    last_ok: Option<i64>,
    error: Option<String>,
    admin_user: Option<String>,
    interval_s: u32,
    /// Every field the server itself reported.
    raw: Value,
    up: bool,
    listeners: i64,
    mounts: usize,
    /// Percent of polls answered in the last 24 hours; none if unknown.
    uptime: Option<f64>,
}

#[derive(Serialize)]
struct MountView {
    id: u32,
    server: String,
    live: bool,
    /// False when the server marks it private.
    public: bool,
    mount_type: String,
    samplerate: Option<i64>,
    channels: Option<i64>,
    slow_listeners: Option<i64>,
    incoming_bps: Option<i64>,
    outgoing_kbps: Option<i64>,
    total_listeners: Option<i64>,
    bytes_read: Option<i64>,
    bytes_sent: Option<i64>,
    first_seen: i64,
    /// Every field the server itself reported, such as raw.source_ip.
    raw: Value,
    mount: String,
    name: String,
    description: String,
    genre: String,
    content_type: String,
    codec: &'static str,
    bitrate: Option<i64>,
    listeners: i64,
    peak: i64,
    max_listeners: Option<i64>,
    title: String,
    started: Option<i64>,
    /// Empty unless it is a normal web address.
    listen_url: String,
    songs: Vec<SongView>,
}

#[derive(Serialize)]
struct SongView {
    title: String,
    started: i64,
}

#[derive(Serialize)]
struct ListenerView {
    server: String,
    mount: String,
    /// The server's number for this connection.
    client_id: u64,
    ip: String,
    user_agent: String,
    referer: String,
    username: String,
    /// Bytes behind the live stream.
    lag: Option<i64>,
    connected: i64,
    last_seen: i64,
    disconnected: Option<i64>,
    /// Seconds connected.
    duration: i64,
}

#[derive(Serialize)]
struct EventView {
    time: i64,
    server: Option<String>,
    kind: String,
    message: String,
}

#[derive(Serialize)]
struct Hour {
    start: i64,
    listeners: f64,
    /// Share of the busiest hour, 0 to 100, for drawing bars.
    percent: f64,
}

#[derive(FromRow)]
struct ServerRow {
    id: u32,
    name: String,
    up: bool,
    polls: i64,
    polls_up: i64,
    #[sqlx(try_from = "String")]
    server_type: ServerType,
    base_url: String,
    build: Option<String>,
    server_start: Option<DateTime<Utc>>,
    last_ok_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    admin_user: Option<String>,
    poll_interval_s: u32,
    data: Option<String>,
}

#[derive(FromRow)]
struct MountRow {
    id: u32,
    server_id: u32,
    mount: String,
    stream_name: String,
    description: String,
    genre: String,
    content_type: String,
    listen_url: String,
    bitrate_kbps: Option<i64>,
    max_listeners: Option<i64>,
    listeners: Option<i64>,
    listener_peak: Option<i64>,
    is_live: bool,
    is_public: bool,
    mount_type: String,
    samplerate: Option<i64>,
    channels: Option<i64>,
    slow_listeners: Option<i64>,
    incoming_bps: Option<i64>,
    outgoing_kbps: Option<i64>,
    listener_conns_total: Option<i64>,
    bytes_read_total: Option<i64>,
    bytes_sent_total: Option<i64>,
    first_seen: DateTime<Utc>,
    data: Option<String>,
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

/// Connected listeners (all of them), or the newest sessions.
async fn sessions(
    db: &MySqlPool,
    server: Option<u32>,
    online: bool,
) -> sqlx::Result<Vec<ListenerView>> {
    let rows: Vec<SessionRow> = sqlx::query_as(
        "SELECT s.name AS server, m.mount, l.client_id, CAST(l.ip AS CHAR) AS ip, l.user_agent,
                l.referer, l.username, l.lag, l.connected_at, l.last_seen, l.disconnected_at
         FROM listener_sessions l JOIN mounts m ON m.id = l.mount_id
         JOIN servers s ON s.id = m.server_id
         WHERE (? IS NULL OR s.id = ?) AND (NOT ? OR l.disconnected_at IS NULL)
         ORDER BY l.connected_at DESC, l.id DESC LIMIT ?",
    )
    .bind(server)
    .bind(server)
    .bind(online)
    .bind(if online { 100_000 } else { 500 })
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| ListenerView {
            server: r.server,
            mount: r.mount,
            client_id: r.client_id,
            ip: plain_ip(r.ip),
            user_agent: r.user_agent,
            referer: r.referer,
            username: r.username,
            lag: r.lag,
            connected: r.connected_at.timestamp(),
            last_seen: r.last_seen.timestamp(),
            disconnected: r.disconnected_at.map(|t| t.timestamp()),
            duration: (r.last_seen - r.connected_at).num_seconds(),
        })
        .collect())
}

/// Stored IPv4 addresses look like ::ffff:192.0.2.1; show the usual form.
pub fn plain_ip(ip: String) -> String {
    ip.parse::<IpAddr>().map_or(ip, |ip| ip.to_canonical().to_string())
}

fn json(data: Option<String>) -> Value {
    data.and_then(|d| serde_json::from_str(&d).ok()).unwrap_or(Value::Null)
}

impl Report {
    /// `server` limits the report to one server.
    pub async fn load(db: &MySqlPool, server: Option<u32>) -> Result<Self> {
        let now = Utc::now();
        // A server we stopped asking is not "up", whatever it last said.
        let rows: Vec<ServerRow> = sqlx::query_as(
            "SELECT s.id, s.name,
                COALESCE(s.last_error IS NULL AND s.last_ok_at >
                  UTC_TIMESTAMP() - INTERVAL (3 * s.poll_interval_s + 30) SECOND, FALSE) AS up,
                s.server_type, s.base_url, s.build, s.server_start, s.last_ok_at, s.last_error, s.admin_user,
                s.poll_interval_s,
                (SELECT data FROM server_latest d WHERE d.server_id = s.id) AS data,
                COUNT(x.ts) AS polls, CAST(COALESCE(SUM(x.up), 0) AS SIGNED) AS polls_up
             FROM servers s LEFT JOIN server_samples x
               ON x.server_id = s.id AND x.ts > UTC_TIMESTAMP() - INTERVAL 24 HOUR
             WHERE s.enabled AND (? IS NULL OR s.id = ?)
             GROUP BY s.id ORDER BY s.name",
        )
        .bind(server)
        .bind(server)
        .fetch_all(db)
        .await?;
        let mounts: Vec<MountRow> = sqlx::query_as(
            "SELECT m.id, m.server_id, m.mount, m.stream_name, m.description, m.genre,
                m.content_type, m.listen_url, m.bitrate_kbps, m.max_listeners, x.listeners,
                x.listener_peak, m.is_live, m.is_public, m.mount_type, m.samplerate, m.channels,
                x.slow_listeners, x.incoming_bps, x.outgoing_kbps, x.listener_conns_total,
                x.bytes_read_total, x.bytes_sent_total, m.first_seen, d.data
             FROM mounts m LEFT JOIN mount_samples x ON x.mount_id = m.id
               AND x.ts = (SELECT MAX(ts) FROM mount_samples y WHERE y.mount_id = m.id)
             LEFT JOIN mount_latest d ON d.mount_id = m.id
             ORDER BY COALESCE(x.listeners, 0) DESC, m.stream_name, m.mount",
        )
        .fetch_all(db)
        .await?;
        let (mut views, mut idle) = (Vec::new(), Vec::new());
        for m in mounts {
            let Some(server) = rows.iter().find(|s| s.id == m.server_id) else { continue };
            // When a server is down we can't say that its mounts are live.
            let live = m.is_live && server.up;
            let songs: Vec<(String, DateTime<Utc>, bool)> = sqlx::query_as(
                "SELECT title, started_at, ended_at IS NULL FROM song_history
                 WHERE mount_id = ? ORDER BY started_at DESC, id DESC LIMIT 11",
            )
            .bind(m.id)
            .fetch_all(db)
            .await?;
            let current = songs.iter().find(|(_, _, playing)| *playing);
            let list = if live { &mut views } else { &mut idle };
            list.push(MountView {
                id: m.id,
                live,
                public: m.is_public,
                mount_type: m.mount_type,
                samplerate: m.samplerate,
                channels: m.channels,
                slow_listeners: m.slow_listeners.filter(|_| live),
                incoming_bps: m.incoming_bps.filter(|_| live),
                outgoing_kbps: m.outgoing_kbps.filter(|_| live),
                total_listeners: m.listener_conns_total,
                bytes_read: m.bytes_read_total,
                bytes_sent: m.bytes_sent_total,
                first_seen: m.first_seen.timestamp(),
                raw: json(m.data),
                server: server.name.clone(),
                title: current.map(|(title, ..)| title.clone()).unwrap_or_default(),
                started: current.map(|(_, t, _)| t.timestamp()),
                songs: songs
                    .iter()
                    .filter(|(_, _, playing)| !playing)
                    .take(10)
                    .map(|(title, t, _)| SongView { title: title.clone(), started: t.timestamp() })
                    .collect(),
                codec: codec(&m.content_type),
                name: if m.stream_name.is_empty() { m.mount.clone() } else { m.stream_name },
                mount: m.mount,
                description: m.description,
                genre: m.genre,
                content_type: m.content_type,
                bitrate: m.bitrate_kbps,
                listeners: m.listeners.filter(|_| live).unwrap_or(0),
                peak: m.listener_peak.unwrap_or(0),
                max_listeners: m.max_listeners,
                listen_url: web_url(m.listen_url),
            });
        }
        let servers: Vec<ServerView> = rows
            .into_iter()
            .map(|s| {
                let own = || views.iter().filter(|m| m.server == s.name);
                ServerView {
                    id: s.id,
                    server_type: s.server_type,
                    url: s.base_url,
                    build: s.build.unwrap_or_default(),
                    started: s.server_start.map(|t| t.timestamp()),
                    last_ok: s.last_ok_at.map(|t| t.timestamp()),
                    error: s.last_error,
                    admin_user: s.admin_user,
                    interval_s: s.poll_interval_s,
                    raw: json(s.data),
                    up: s.up,
                    listeners: own().map(|m| m.listeners).sum(),
                    mounts: own().count(),
                    uptime: (s.polls > 0).then(|| s.polls_up as f64 * 100.0 / s.polls as f64),
                    name: s.name,
                }
            })
            .collect();
        let events: Vec<(DateTime<Utc>, Option<String>, String, String)> = sqlx::query_as(
            "SELECT e.ts, s.name, e.kind, e.message FROM events e
             LEFT JOIN servers s ON s.id = e.server_id
             WHERE (? IS NULL OR s.id = ?) ORDER BY e.ts DESC, e.id DESC LIMIT 100",
        )
        .bind(server)
        .bind(server)
        .fetch_all(db)
        .await?;
        Ok(Self {
            idle_mounts: idle,
            listeners: sessions(db, server, true).await?,
            sessions: sessions(db, server, false).await?,
            events: events
                .into_iter()
                .map(|(time, server, kind, message)| EventView {
                    time: time.timestamp(),
                    server,
                    kind,
                    message,
                })
                .collect(),
            updated: now.timestamp(),
            version: env!("CARGO_PKG_VERSION"),
            totals: Totals {
                listeners: views.iter().map(|m| m.listeners).sum(),
                mounts: views.len(),
                servers: servers.len(),
                servers_up: servers.iter().filter(|s| s.up).count(),
            },
            servers,
            mounts: views,
            hours: hours(db, server, now).await?,
        })
    }
}

async fn hours(db: &MySqlPool, server: Option<u32>, now: DateTime<Utc>) -> Result<Vec<Hour>> {
    let rows: Vec<(DateTime<Utc>, f64)> = sqlx::query_as(
        "SELECT r.start, CAST(SUM(r.listeners_sum / NULLIF(r.samples, 0)) AS DOUBLE)
         FROM mount_rollups r JOIN mounts m ON m.id = r.mount_id
         JOIN servers s ON s.id = m.server_id
         WHERE r.bucket_s = 3600 AND r.start >= ? AND s.enabled
           AND (? IS NULL OR s.id = ?) AND r.samples > 0
         GROUP BY r.start ORDER BY r.start",
    )
    .bind(now - TimeDelta::hours(25))
    .bind(server)
    .bind(server)
    .fetch_all(db)
    .await?;
    let busiest = rows.iter().map(|r| r.1).fold(0.0, f64::max);
    let skip = rows.len().saturating_sub(24);
    Ok(rows
        .into_iter()
        .skip(skip)
        .map(|(start, listeners)| Hour {
            start: start.timestamp(),
            listeners,
            percent: if busiest > 0.0 { listeners * 100.0 / busiest } else { 0.0 },
        })
        .collect())
}

/// Stream owners choose this text; only let real web links through.
fn web_url(url: String) -> String {
    match url::Url::parse(&url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => url,
        _ => String::new(),
    }
}

fn codec(content_type: &str) -> &'static str {
    let t = content_type.to_ascii_lowercase();
    // Order matters: "audio/ogg; codecs=opus" must not match plain Ogg.
    for (needle, name) in [
        ("opus", "Opus"),
        ("flac", "FLAC"),
        ("vorbis", "Vorbis"),
        ("aacp", "AAC+"),
        ("aac", "AAC"),
        ("mpeg", "MP3"),
        ("ogg", "Ogg"),
        ("video", "Video"),
    ] {
        if t.contains(needle) {
            return name;
        }
    }
    ""
}

pub struct Templates {
    /// Your own templates; one with the same name replaces a built-in one.
    dir: PathBuf,
}

impl Templates {
    pub fn new(data_dir: &Path) -> Self {
        Self { dir: data_dir.join("templates") }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Name, purpose, and whether it is your own.
    pub fn list(&self) -> Vec<(String, String, bool)> {
        let mut all: Vec<_> = BUILT_IN
            .iter()
            .map(|(name, purpose, _)| {
                (name.to_string(), purpose.to_string(), self.dir.join(name).exists())
            })
            .collect();
        for entry in std::fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if check_name(&name).is_ok() && !all.iter().any(|(n, ..)| *n == name) {
                all.push((name, "your template".into(), true));
            }
        }
        all
    }

    pub fn source(&self, name: &str) -> Result<String> {
        check_name(name)?;
        let own = self.dir.join(name);
        if own.exists() {
            return std::fs::read_to_string(&own)
                .with_context(|| format!("cannot read {}", own.display()));
        }
        match BUILT_IN.iter().find(|(n, ..)| *n == name) {
            Some((.., text)) => Ok(text.to_string()),
            None => bail!("no template called {name}; put it in {}", self.dir.display()),
        }
    }

    pub fn render(&self, name: &str, report: &Report) -> Result<String> {
        render(name, &self.source(name)?, report)
    }
}

fn check_name(name: &str) -> Result<()> {
    let safe = name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    let known = [".html", ".json", ".xml", ".txt"].iter().any(|end| name.ends_with(end));
    ensure!(
        safe && known && !name.starts_with('.') && name.len() <= 100,
        "template names use letters, digits, . _ - and end in .html, .json, .xml or .txt"
    );
    Ok(())
}

fn render(name: &str, source: &str, report: &Report) -> Result<String> {
    let mut env = Environment::new();
    env.set_undefined_behavior(minijinja::UndefinedBehavior::SemiStrict);
    // A mistake like an endless loop must not hang the collector.
    env.set_fuel(Some(50_000_000));
    // Titles come from strangers: escaping is on unless the file is plain text.
    env.set_auto_escape_callback(|name| match name.rsplit('.').next() {
        Some("json") => AutoEscape::Json,
        Some("txt") => AutoEscape::None,
        _ => AutoEscape::Html,
    });
    env.add_filter("date", date);
    env.add_filter("number", number);
    env.add_filter("duration", duration);
    env.add_template(name, source)
        .and_then(|()| env.get_template(name)?.render(minijinja::value::Serde(report)))
        .map_err(|e| anyhow::anyhow!("template {name}: {}", describe(&e)))
}

fn describe(e: &Error) -> String {
    let line = e.line().map(|l| format!("line {l}: ")).unwrap_or_default();
    format!("{line}{}", e.detail().unwrap_or(&e.kind().to_string()))
}

/// {{ updated|date("%H:%M") }}, in this computer's time zone.
fn date(t: i64, format: Option<&str>) -> Result<String, Error> {
    let time = DateTime::from_timestamp(t, 0)
        .ok_or_else(|| Error::new(ErrorKind::InvalidOperation, "time out of range"))?;
    let mut out = String::new();
    // write! reports a bad format; to_string() would panic.
    write!(out, "{}", time.with_timezone(&Local).format(format.unwrap_or("%Y-%m-%d %H:%M")))
        .map_err(|_| Error::new(ErrorKind::InvalidOperation, "bad date format"))?;
    Ok(out)
}

/// {{ 12345|number }} gives 12,345. Fractions are rounded.
fn number(n: f64) -> String {
    let digits = format!("{:.0}", n.abs());
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    if n <= -0.5 { format!("-{out}") } else { out }
}

/// {{ l.duration|duration }} gives "2h 5m".
fn duration(seconds: i64) -> String {
    let (d, h, m, s) =
        (seconds / 86400, seconds / 3600 % 24, seconds / 60 % 60, seconds.max(0) % 60);
    match () {
        () if d > 0 => format!("{d}d {h}h"),
        () if h > 0 => format!("{h}h {m}m"),
        () if m > 0 => format!("{m}m {s}s"),
        () => format!("{s}s"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVIL: &str = "</script><img src=x onerror=alert(1)>\"'";

    fn sample() -> Report {
        let person = || ListenerView {
            server: "S".into(),
            mount: "/a".into(),
            client_id: 7,
            ip: "192.0.2.7".into(),
            user_agent: EVIL.into(),
            referer: EVIL.into(),
            username: EVIL.into(),
            lag: Some(0),
            connected: 1_800_000_000,
            last_seen: 1_800_000_065,
            disconnected: None,
            duration: 65,
        };
        let mount = |url: &str| MountView {
            id: 1,
            live: true,
            public: false,
            mount_type: EVIL.into(),
            samplerate: Some(48000),
            channels: None,
            slow_listeners: Some(0),
            incoming_bps: Some(64000),
            outgoing_kbps: None,
            total_listeners: Some(9),
            bytes_read: Some(1),
            bytes_sent: Some(2),
            first_seen: 1,
            raw: serde_json::json!({ EVIL: EVIL, "source_ip": "203.0.113.5" }),
            server: "S".into(),
            mount: "/a".into(),
            name: EVIL.into(),
            description: EVIL.into(),
            genre: EVIL.into(),
            content_type: "audio/ogg; codecs=opus".into(),
            codec: codec("audio/ogg; codecs=opus"),
            bitrate: Some(64),
            listeners: 1234,
            peak: 2000,
            max_listeners: None,
            title: EVIL.into(),
            started: Some(1_800_000_000),
            listen_url: web_url(url.into()),
            songs: vec![SongView { title: EVIL.into(), started: 1_799_999_000 }],
        };
        Report {
            updated: 1_800_000_000,
            version: "t",
            totals: Totals { listeners: 1234, mounts: 2, servers: 1, servers_up: 1 },
            servers: vec![ServerView {
                id: 1,
                server_type: ServerType::Dnas,
                url: "https://x".into(),
                build: EVIL.into(),
                started: None,
                last_ok: Some(1),
                error: Some(EVIL.into()),
                admin_user: Some(EVIL.into()),
                interval_s: 30,
                raw: serde_json::json!({ "location": EVIL }),
                name: EVIL.into(),
                up: true,
                listeners: 1234,
                mounts: 2,
                uptime: Some(99.95),
            }],
            mounts: vec![mount("http://x/a"), mount("javascript:alert(1)")],
            idle_mounts: vec![mount("")],
            listeners: vec![person()],
            sessions: vec![person()],
            events: vec![EventView {
                time: 1,
                server: None,
                kind: "x".into(),
                message: EVIL.into(),
            }],
            hours: vec![Hour { start: 1_800_000_000, listeners: 3.5, percent: 100.0 }],
        }
    }

    #[test]
    fn built_in_templates_render_and_escape() {
        let mut empty = sample();
        (empty.mounts, empty.servers, empty.hours) = (vec![], vec![], vec![]);
        (empty.listeners, empty.sessions, empty.events) = (vec![], vec![], vec![]);
        empty.idle_mounts = vec![];
        for (name, _, source) in BUILT_IN {
            let out = render(name, source, &sample()).unwrap();
            let blank = render(name, source, &empty).unwrap();
            if name.ends_with(".json") {
                let v: serde_json::Value = serde_json::from_str(&out).unwrap();
                assert_eq!(v["mounts"][0]["title"], EVIL);
                serde_json::from_str::<serde_json::Value>(&blank).unwrap();
            } else {
                assert!(out.contains("1,234") && !out.contains("<img"), "{name}");
            }
            assert!(!out.contains("javascript:"), "{name}");
            let all = matches!(name, "full.html" | "stats.json");
            assert!(!all || out.contains("203.0.113.5"), "{name}");
            assert!(!(all || name == "page.html") || out.contains("192.0.2.7"), "{name}");
        }
    }

    #[test]
    fn mistakes_are_reported_not_fatal() {
        let fail = |s: &str| render("t.html", s, &sample()).unwrap_err().to_string();
        assert!(fail("\n{{ nope.x }}").contains("line 2"));
        assert!(fail("{{ updated|date('%Q') }}").contains("bad date format"));
        assert!(
            fail("{% for a in range(9999) %}{% for b in range(9999) %}x{% endfor %}{% endfor %}")
                .contains("fuel")
        );
        assert!(fail("{% include '/etc/passwd' %}").contains("line 1"));
    }

    #[test]
    fn numbers_and_names() {
        let n = |x| number(x);
        assert_eq!(
            [n(0.0), n(999.6), n(1234567.0), n(-1234.0)],
            ["0", "1,000", "1,234,567", "-1,234"]
        );
        for bad in ["../a.html", ".html", "a.php", "a b.html", "/etc/x.txt"] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
    }
}
