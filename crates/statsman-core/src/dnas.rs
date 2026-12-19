//! Talks to streaming servers and turns their answers into plain structs.
//! Mcaster1DNAS is read here; other types are translated by `other_servers`.

use crate::db::{Server, ServerType};
use crate::other_servers as other;
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};
use url::Url;

const MAX_BODY: usize = 8 * 1024 * 1024;
/// Far above any real server; a hostile one must not fill the database.
const MAX_MOUNTS: usize = 1000;
const MAX_LISTENERS: usize = 50_000;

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

/// Admin user and password.
pub type Login = (String, String);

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

    /// Fetches the stats of any supported server type.
    pub async fn status(
        &self,
        server_type: ServerType,
        base_url: &str,
        login: Option<&Login>,
    ) -> Result<(Status, Duration)> {
        let started = Instant::now();
        let get = |path: &str| self.get(self.0.get(format!("{base_url}{path}")));
        let status = match (server_type, login) {
            (ServerType::Dnas, _) => parse_status(&get("/status-json.xsl").await?)?,
            (ServerType::Icecast2, Some((user, password))) => {
                let url = format!("{base_url}/admin/stats");
                let request = self.0.get(url).basic_auth(user, Some(password));
                other::icecast_admin(&self.get(request).await?)?
            }
            (ServerType::Icecast2, None) => other::icecast_public(&get("/status-json.xsl").await?)?,
            (ServerType::Shoutcast2, Some((user, password))) => {
                let url = Url::parse_with_params(
                    &format!("{base_url}/statistics"),
                    [("pass", password.as_str())],
                )?;
                let body = self.get(self.0.get(url)).await?;
                let url = format!("{base_url}/admin.cgi?mode=bandwidth&type=xml");
                let bandwidth = self.get(self.0.get(url).basic_auth(user, Some(password))).await;
                other::shoutcast(&body, bandwidth.ok().as_deref(), base_url)?
            }
            (ServerType::Shoutcast2, None) => {
                other::shoutcast(&get("/statistics").await?, None, base_url)?
            }
            (ServerType::Steamcast, _) => other::steamcast(&get("/status.xml").await?, base_url)?,
        };
        ensure!(status.mounts.len() <= MAX_MOUNTS, "server lists more than {MAX_MOUNTS} mounts");
        Ok((status, started.elapsed()))
    }

    pub async fn listeners(
        &self,
        server: &Server,
        mount: &str,
        (user, password): &Login,
    ) -> Result<Vec<Listener>> {
        let shoutcast = server.server_type == ServerType::Shoutcast2;
        let url = if shoutcast {
            let sid = other::shoutcast_sid(mount)?;
            Url::parse_with_params(
                &format!("{}/admin.cgi", server.base_url),
                [("sid", sid), ("mode", "viewxml"), ("page", "3")],
            )?
        } else {
            let url = format!("{}/admin/listclients", server.base_url);
            Url::parse_with_params(&url, [("mount", mount)])?
        };
        let body = self.get(self.0.get(url).basic_auth(user, Some(password))).await?;
        let list =
            if shoutcast { other::shoutcast_listeners(&body)? } else { parse_listeners(&body)? };
        ensure!(list.len() <= MAX_LISTENERS, "server lists more than {MAX_LISTENERS} listeners");
        Ok(list)
    }

    /// Disconnects one listener.
    pub async fn kick(
        &self,
        server: &Server,
        mount: &str,
        client_id: u64,
        login: &Login,
    ) -> Result<()> {
        let id = client_id.to_string();
        if server.server_type == ServerType::Shoutcast2 {
            let parameters = [("mode", "kickdst"), ("kickdst", id.as_str())];
            return self.shoutcast_command(&server.base_url, mount, login, &parameters).await;
        }
        let url = Url::parse_with_params(
            &format!("{}/admin/killclient", server.base_url),
            [("mount", mount), ("id", &id)],
        )?;
        self.get(self.0.get(url).basic_auth(&login.0, Some(&login.1))).await.map(|_| ())
    }

    pub async fn shoutcast_command(
        &self,
        base_url: &str,
        mount: &str,
        (user, password): &Login,
        parameters: &[(&str, &str)],
    ) -> Result<()> {
        let mut url = Url::parse(&format!("{base_url}/admin.cgi"))?;
        url.query_pairs_mut()
            .append_pair("sid", other::shoutcast_sid(mount)?)
            .extend_pairs(parameters);
        let request = self.0.get(url).basic_auth(user, Some(password));
        let status = request.send().await.map_err(|e| e.without_url())?.status();
        // It answers commands by redirecting back to a page.
        ensure!(status.is_success() || status.is_redirection(), "server answered HTTP {status}");
        Ok(())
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

/// Text from servers and listeners, without characters that could control a
/// terminal, break a line or reverse the reading direction to mislead.
pub fn clean(text: &str) -> String {
    let odd =
        |c: char| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    text.chars().filter(|c| !odd(*c)).collect::<String>().trim().to_string()
}

fn text(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => clean(s),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn time(v: &Value, key: &str) -> Option<DateTime<Utc>> {
    // DNAS format first, then the two Icecast2 uses.
    let formats = ["%d/%b/%Y:%H:%M:%S %z", "%a, %d %b %Y %H:%M:%S %z", "%Y-%m-%dT%H:%M:%S%z"];
    let value = text(v, key);
    formats.iter().find_map(|f| DateTime::parse_from_str(&value, f).ok()).map(|t| t.to_utc())
}

pub fn parse_status(body: &str) -> Result<Status> {
    let root: Value = serde_json::from_str(body).context("server sent invalid JSON")?;
    let s = root.get("mcaster1stats").context("not a Mcaster1DNAS server (no mcaster1stats)")?;
    Ok(status_from(s))
}

/// Builds a Status from DNAS field names.
pub fn status_from(s: &Value) -> Status {
    // "source" is missing when there are no mounts.
    let mounts: Vec<Mount> = match s.get("source") {
        Some(Value::Array(list)) => list.iter().filter_map(parse_mount).collect(),
        Some(one @ Value::Object(_)) => parse_mount(one).into_iter().collect(),
        _ => Vec::new(),
    };
    let mut raw = s.clone();
    if let Some(fields) = raw.as_object_mut() {
        fields.remove("source");
    }
    Status {
        raw,
        server_start: time(s, "server_start"),
        build: Some(text(s, "build")).filter(|b| !b.is_empty()).unwrap_or(text(s, "server_id")),
        // Some servers leave these totals out.
        listeners: num(s, "listeners")
            .or_else(|| Some(mounts.iter().filter_map(|m| m.listeners).sum())),
        sources: num(s, "sources")
            .or_else(|| Some(mounts.iter().filter(|m| m.live).count() as i64)),
        clients: num(s, "clients"),
        outgoing_kbps: num(s, "outgoing_kbitrate"),
        connections: num(s, "connections"),
        listener_connections: num(s, "listener_connections"),
        kbytes_read: num(s, "stream_kbytes_read"),
        kbytes_sent: num(s, "stream_kbytes_sent"),
        mounts,
    }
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
    let stream_start = time(m, "stream_start").or(time(m, "stream_start_iso8601"));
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
            public: m.get("public").and_then(Value::as_bool).unwrap_or(num(m, "public") == Some(1)),
            stream_name: text(m, "server_name"),
            description: text(m, "server_description"),
            genre: text(m, "genre"),
            content_type: text(m, "server_type"),
            listen_url: text(m, "listenurl"),
            bitrate_kbps: known(m, "bitrate")
                .or(known(m, "ice_bitrate"))
                .or(known(m, "ice-bitrate")),
            samplerate: known(m, "audio_samplerate")
                .or(known(m, "mpeg_samplerate"))
                .or(known(m, "ice-samplerate")),
            channels: known(m, "audio_channels")
                .or(known(m, "mpeg_channels"))
                .or(known(m, "ice-channels")),
            max_listeners: num(m, "max_listeners").filter(|n| *n >= 0),
            icy2: Value::Object(icy2).to_string(),
        },
    })
}

pub fn parse_listeners(body: &str) -> Result<Vec<Listener>> {
    let doc = roxmltree::Document::parse(body).context("server sent invalid XML")?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("mcaster1stats") || root.has_tag_name("icestats"),
        "unexpected answer to listclients"
    );
    Ok(root
        .descendants()
        .filter(|n| n.has_tag_name("listener"))
        .filter_map(|n| {
            let field = |name: &str| {
                n.children()
                    .find(|c| c.has_tag_name(name))
                    .and_then(|c| c.text())
                    .map(clean)
                    .unwrap_or_default()
            };
            Some(Listener {
                // Icecast2 only has the ID element.
                client_id: n
                    .attribute("id")
                    .map_or_else(|| field("ID"), str::to_string)
                    .parse()
                    .ok()?,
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
    fn text_cannot_control_a_terminal() {
        let s = parse_status(
            r#"{"mcaster1stats":{"source":[{"mount":"/a","title":"\u001b[2JHi\r\nthere\u202e ü"}]}}"#,
        );
        assert_eq!(s.unwrap().mounts[0].title, "[2JHithere ü");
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
