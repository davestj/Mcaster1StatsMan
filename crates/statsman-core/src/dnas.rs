//! Talks to a Mcaster1DNAS server and turns its answers into plain structs.

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};
use url::Url;

const MAX_BODY: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Status {
    pub server_start: Option<DateTime<Utc>>,
    pub build: String,
    pub listeners: Option<i64>,
    pub sources: Option<i64>,
    pub clients: Option<i64>,
    pub outgoing_kbps: Option<i64>,
    pub connections: Option<i64>,
    pub listener_connections: Option<i64>,
    pub kbytes_read: Option<i64>,
    pub kbytes_sent: Option<i64>,
    pub mounts: Vec<Mount>,
    /// Every field the server sent, apart from the mounts.
    pub raw: Value,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Mount {
    pub info: MountInfo,
    /// False for mounts the server lists but nobody is streaming to.
    pub live: bool,
    pub stream_start: Option<DateTime<Utc>>,
    pub metadata_updated: Option<DateTime<Utc>>,
    pub title: String,
    pub listeners: Option<i64>,
    pub listener_peak: Option<i64>,
    pub slow_listeners: Option<i64>,
    pub listener_connections: Option<i64>,
    pub incoming_bps: Option<i64>,
    pub outgoing_kbps: Option<i64>,
    pub bytes_read: Option<i64>,
    pub bytes_sent: Option<i64>,
    /// Every field the server sent for this mount.
    pub raw: Value,
}

/// The parts of a mount that rarely change.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MountInfo {
    pub mount: String,
    pub mount_type: String,
    pub public: bool,
    pub stream_name: String,
    pub description: String,
    pub genre: String,
    pub content_type: String,
    pub listen_url: String,
    pub bitrate_kbps: Option<i64>,
    pub samplerate: Option<i64>,
    pub channels: Option<i64>,
    pub max_listeners: Option<i64>,
    pub icy2: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Listener {
    pub client_id: u64,
    pub ip: Ipv6Addr,
    pub user_agent: String,
    pub referer: String,
    pub username: String,
    pub lag: Option<i64>,
    pub connected_s: i64,
}

/// Cleans up a server address: adds https://, drops any path, rejects passwords in URLs.
pub fn normalize_url(input: &str) -> Result<String> {
    let input = input.trim();
    let full = if input.contains("://") { input.to_string() } else { format!("https://{input}") };
    let url = Url::parse(&full).with_context(|| format!("bad server URL: {input}"))?;
    ensure!(matches!(url.scheme(), "http" | "https"), "server URL must be http or https");
    ensure!(url.has_host(), "server URL has no host name");
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "do not put a login in the URL; use the admin login option"
    );
    Ok(url.origin().ascii_serialization())
}

#[derive(Clone)]
pub struct Client(reqwest::Client);

impl Client {
    pub fn new() -> Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(concat!("Mcaster1StatsMan/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self(http))
    }

    pub async fn status(&self, base_url: &str) -> Result<(Status, Duration)> {
        let started = Instant::now();
        let body = self.get(self.0.get(format!("{base_url}/status-json.xsl"))).await?;
        let elapsed = started.elapsed();
        Ok((parse_status(&body)?, elapsed))
    }

    pub async fn listeners(
        &self,
        base_url: &str,
        mount: &str,
        user: &str,
        password: &str,
    ) -> Result<Vec<Listener>> {
        let mut url = Url::parse(base_url)?.join("/admin/listclients")?;
        url.query_pairs_mut().append_pair("mount", mount);
        let body = self.get(self.0.get(url).basic_auth(user, Some(password))).await?;
        parse_listeners(&body)
    }

    async fn get(&self, request: reqwest::RequestBuilder) -> Result<String> {
        // without_url: error text is stored and shown, so keep it short.
        let mut response = request.send().await.map_err(|e| e.without_url())?;
        let status = response.status();
        if status == reqwest::StatusCode::UNAUTHORIZED {
            bail!("admin login rejected (HTTP 401)");
        }
        ensure!(status.is_success(), "server answered HTTP {status}");
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| e.without_url())? {
            body.extend_from_slice(&chunk);
            ensure!(body.len() <= MAX_BODY, "response is too large");
        }
        Ok(String::from_utf8_lossy(&body).into_owned())
    }
}

/// Numbers arrive as numbers or as strings depending on the field.
fn num(v: &Value, key: &str) -> Option<i64> {
    match v.get(key)? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Like `num`, for fields where the server sends 0 to mean "not known".
fn known(v: &Value, key: &str) -> Option<i64> {
    num(v, key).filter(|n| *n > 0)
}

fn text(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn time(v: &Value, key: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_str(&text(v, key), "%d/%b/%Y:%H:%M:%S %z").ok().map(|t| t.to_utc())
}

pub fn parse_status(body: &str) -> Result<Status> {
    let root: Value = serde_json::from_str(body).context("server sent invalid JSON")?;
    let s = root.get("mcaster1stats").context("not a Mcaster1DNAS server (no mcaster1stats)")?;
    // "source" is missing when there are no mounts.
    let mounts = match s.get("source") {
        Some(Value::Array(list)) => list.iter().filter_map(parse_mount).collect(),
        Some(one @ Value::Object(_)) => parse_mount(one).into_iter().collect(),
        _ => Vec::new(),
    };
    let mut raw = s.clone();
    if let Some(fields) = raw.as_object_mut() {
        fields.remove("source");
    }
    Ok(Status {
        raw,
        server_start: time(s, "server_start"),
        build: text(s, "build"),
        listeners: num(s, "listeners"),
        sources: num(s, "sources"),
        clients: num(s, "clients"),
        outgoing_kbps: num(s, "outgoing_kbitrate"),
        connections: num(s, "connections"),
        listener_connections: num(s, "listener_connections"),
        kbytes_read: num(s, "stream_kbytes_read"),
        kbytes_sent: num(s, "stream_kbytes_sent"),
        mounts,
    })
}

fn parse_mount(m: &Value) -> Option<Mount> {
    let mount = text(m, "mount");
    if mount.is_empty() {
        return None;
    }
    let icy2: Map<String, Value> = m
        .as_object()?
        .iter()
        .filter(|(k, _)| k.starts_with("icy2-") && *k != "icy2-track-title")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let stream_start = time(m, "stream_start");
    let title = match (text(m, "artist"), text(m, "title")) {
        (artist, title) if artist.is_empty() || title.is_empty() => artist + &title,
        (artist, title) => format!("{artist} - {title}"),
    };
    Some(Mount {
        raw: m.clone(),
        live: stream_start.is_some() || known(m, "connected").is_some(),
        stream_start,
        metadata_updated: time(m, "metadata_updated"),
        title,
        listeners: num(m, "listeners"),
        listener_peak: num(m, "listener_peak"),
        slow_listeners: num(m, "slow_listeners"),
        listener_connections: num(m, "listener_connections"),
        incoming_bps: num(m, "incoming_bitrate"),
        outgoing_kbps: num(m, "outgoing_kbitrate"),
        bytes_read: num(m, "total_bytes_read"),
        bytes_sent: num(m, "total_bytes_sent"),
        info: MountInfo {
            mount,
            mount_type: text(m, "mount_type"),
            // Not said means private: only publish what is meant to be public.
            public: m.get("public").and_then(Value::as_bool).unwrap_or(false),
            stream_name: text(m, "server_name"),
            description: text(m, "server_description"),
            genre: text(m, "genre"),
            content_type: text(m, "server_type"),
            listen_url: text(m, "listenurl"),
            bitrate_kbps: known(m, "bitrate").or(known(m, "ice_bitrate")),
            samplerate: known(m, "audio_samplerate").or(known(m, "mpeg_samplerate")),
            channels: known(m, "audio_channels").or(known(m, "mpeg_channels")),
            max_listeners: num(m, "max_listeners").filter(|n| *n >= 0),
            icy2: Value::Object(icy2).to_string(),
        },
    })
}

pub fn parse_listeners(body: &str) -> Result<Vec<Listener>> {
    let doc = roxmltree::Document::parse(body).context("server sent invalid XML")?;
    let root = doc.root_element();
    ensure!(root.has_tag_name("mcaster1stats"), "unexpected answer to listclients");
    Ok(root
        .descendants()
        .filter(|n| n.has_tag_name("listener"))
        .filter_map(|n| {
            let field = |name: &str| {
                n.children()
                    .find(|c| c.has_tag_name(name))
                    .and_then(|c| c.text())
                    .unwrap_or("")
                    .trim()
                    .to_string()
            };
            Some(Listener {
                client_id: n.attribute("id")?.parse().ok()?,
                ip: match field("IP").parse().ok()? {
                    IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                    IpAddr::V6(v6) => v6,
                },
                user_agent: field("UserAgent"),
                referer: field("Referer"),
                username: field("username"),
                lag: field("lag").parse().ok(),
                connected_s: field("Connected").parse().unwrap_or(0),
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = include_str!("../tests/fixtures/status.json");

    #[test]
    fn parses_status() {
        let s = parse_status(STATUS).unwrap();
        assert_eq!(s.server_start.unwrap().to_rfc3339(), "2026-12-11T05:07:11+00:00");
        assert_eq!((s.sources, s.connections), (Some(1), Some(752819)));
        assert_eq!(s.mounts.len(), 2);

        let live = &s.mounts[0];
        assert!(live.live);
        assert_eq!(live.title, "Hank Williams， Jr. - Family \"Tradition\"");
        assert_eq!(live.bytes_read, Some(10973724651));
        assert_eq!(live.info.max_listeners, None);
        assert_eq!(live.info.icy2, r#"{"icy2-version":"2.2"}"#);

        let idle = &s.mounts[1];
        assert!(!idle.live);
        assert_eq!(idle.info.max_listeners, Some(200));
        assert_eq!(idle.info.bitrate_kbps, None);
    }

    #[test]
    fn handles_no_mounts_and_wrong_servers() {
        let s = parse_status(r#"{"mcaster1stats":{"listeners":0}}"#).unwrap();
        assert!(s.mounts.is_empty());
        assert!(parse_status(r#"{"icestats":{}}"#).is_err());
        assert!(parse_status("<html>").is_err());
    }

    #[test]
    fn parses_listeners() {
        let xml = r#"<?xml version="1.0"?><mcaster1stats><source mount="/a"><listeners>2</listeners>
            <listener id="42"><ID>42</ID><IP>192.0.2.7</IP><UserAgent>VLC &amp; co</UserAgent>
            <lag>0</lag><Connected>61</Connected></listener>
            <listener id="43"><ID>43</ID><IP>2001:db8::1</IP></listener></source></mcaster1stats>"#;
        let l = parse_listeners(xml).unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].ip.to_string(), "::ffff:192.0.2.7");
        assert_eq!((l[0].user_agent.as_str(), l[0].connected_s), ("VLC & co", 61));
        assert_eq!(l[1].ip.to_string(), "2001:db8::1");
    }

    #[test]
    fn normalizes_urls() {
        let ok = |s| normalize_url(s).unwrap();
        assert_eq!(ok("dnas.example.com:9443"), "https://dnas.example.com:9443");
        assert_eq!(ok("http://h:8000/status-json.xsl"), "http://h:8000");
        for bad in ["ftp://h", "https://u:p@h", "", "https://"] {
            assert!(normalize_url(bad).is_err(), "{bad}");
        }
    }
}
