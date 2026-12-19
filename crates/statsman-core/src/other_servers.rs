//! Icecast2, SHOUTcast v2 and Steamcast answers, translated to DNAS field
//! names so the rest of StatsMan treats every server alike. Original fields
//! are kept next to the translated ones.

use crate::dnas::{Listener, Status, status_from};
use anyhow::{Context, Result, ensure};
use roxmltree::{Document, Node};
use serde_json::{Map, Value, json};
use std::net::{IpAddr, Ipv6Addr};

type Fields = Map<String, Value>;

fn child<'a>(node: Node<'a, 'a>, name: &str) -> Option<Node<'a, 'a>> {
    node.children().find(|c| c.has_tag_name(name))
}

/// Simple child elements as fields; nested ones are skipped.
fn fields(node: Node) -> Fields {
    node.children()
        .filter(|c| c.is_element() && !c.children().any(|g| g.is_element()))
        .map(|c| (c.tag_name().name().to_string(), json!(c.text().unwrap_or("").trim())))
        .collect()
}

/// Copies fields to their DNAS names.
fn translate(mut from: Fields, names: &[(&str, &str)]) -> Fields {
    for (theirs, ours) in names {
        if let Some(value) = from.get(*theirs).cloned() {
            from.insert(ours.to_string(), value);
        }
    }
    from
}

/// Icecast2 `/admin/stats`, which has every field.
pub fn icecast_admin(body: &str) -> Result<Status> {
    let doc = Document::parse(body).context("server sent invalid XML")?;
    let root = doc.root_element();
    ensure!(root.has_tag_name("icestats"), "not an Icecast2 server");
    let mut all = fields(root);
    let sources = root.children().filter(|c| c.has_tag_name("source")).map(|s| {
        let mut source = fields(s);
        source.insert("mount".into(), json!(s.attribute("mount").unwrap_or("")));
        Value::Object(source)
    });
    all.insert("source".into(), sources.collect());
    Ok(status_from(&Value::Object(all)))
}

/// Icecast2 `/status-json.xsl`: public, with fewer fields and no mount names.
pub fn icecast_public(body: &str) -> Result<Status> {
    let mut root: Value = serde_json::from_str(body).context("server sent invalid JSON")?;
    let stats = root.get_mut("icestats").context("not an Icecast2 server (no icestats)")?;
    let sources = match stats.get_mut("source").map(Value::take) {
        Some(Value::Array(list)) => list,
        Some(one @ Value::Object(_)) => vec![one],
        _ => Vec::new(),
    };
    let sources = sources.into_iter().filter_map(|mut s| {
        let url = url::Url::parse(s.get("listenurl")?.as_str()?).ok()?;
        let fields = s.as_object_mut()?;
        fields.insert("mount".into(), json!(url.path()));
        // Not reported here. Anyone can read this page, so treat it as public.
        fields.insert("public".into(), json!(true));
        Some(s)
    });
    let sources: Value = sources.collect();
    stats.as_object_mut().context("unexpected answer")?.insert("source".into(), sources);
    Ok(status_from(stats))
}

/// SHOUTcast v2 `/statistics`, plus `mode=bandwidth` when we have a login.
pub fn shoutcast(body: &str, bandwidth: Option<&str>, base_url: &str) -> Result<Status> {
    let doc = Document::parse(body).context("server sent invalid XML")?;
    let stats = child(doc.root_element(), "STREAMSTATS")
        .context("not a SHOUTcast v2 server (no STREAMSTATS)")?;
    let mut all = translate(
        fields(stats),
        &[("CURRENTLISTENERS", "listeners"), ("ACTIVESTREAMS", "sources"), ("VERSION", "build")],
    );
    if let Some(doc) = bandwidth.and_then(|b| Document::parse(b).ok()) {
        for (name, ours) in [("RECV", "stream_kbytes_read"), ("SENT", "stream_kbytes_sent")] {
            let bytes = child(doc.root_element(), name).and_then(|n| n.text()?.trim().parse().ok());
            if let Some(bytes) = bytes {
                let bytes: i64 = bytes;
                all.insert(format!("BANDWIDTH_{name}"), json!(bytes));
                all.insert(ours.into(), json!(bytes / 1024));
            }
        }
    }
    let streams = stats.children().filter(|c| c.has_tag_name("STREAM")).map(|s| {
        let id = s.attribute("id").unwrap_or("1");
        let mut stream = translate(
            fields(s),
            &[
                ("SERVERTITLE", "server_name"),
                ("SERVERGENRE", "genre"),
                ("SERVERURL", "server_url"),
                ("CONTENT", "server_type"),
                ("SONGTITLE", "title"),
                ("BITRATE", "bitrate"),
                ("SAMPLERATE", "audio_samplerate"),
                ("CURRENTLISTENERS", "listeners"),
                ("PEAKLISTENERS", "listener_peak"),
                ("MAXLISTENERS", "max_listeners"),
                ("STREAMHITS", "listener_connections"),
                ("STREAMLISTED", "public"),
                ("STREAMSOURCE", "source_ip"),
            ],
        );
        let on = stream.get("STREAMSTATUS").and_then(Value::as_str) == Some("1");
        stream.insert("connected".into(), json!(i64::from(on)));
        // Custom paths are optional and can repeat; this address always works.
        stream.insert("mount".into(), json!(format!("/stream/{id}")));
        stream.insert("listenurl".into(), json!(format!("{base_url}/stream/{id}/")));
        Value::Object(stream)
    });
    all.insert("source".into(), streams.collect());
    Ok(status_from(&Value::Object(all)))
}

/// The stream number in the mount names made above.
pub fn shoutcast_sid(mount: &str) -> Result<&str> {
    mount.strip_prefix("/stream/").context("not a SHOUTcast stream")
}

/// SHOUTcast v2 `mode=viewxml&page=3`.
pub fn shoutcast_listeners(body: &str) -> Result<Vec<Listener>> {
    let doc = Document::parse(body).context("server sent invalid XML (wrong login?)")?;
    ensure!(doc.root_element().has_tag_name("SHOUTCASTSERVER"), "unexpected listener list");
    Ok(doc
        .root_element()
        .descendants()
        .filter(|n| n.has_tag_name("LISTENER"))
        .filter_map(|n| {
            let field =
                |name| child(n, name).and_then(|c| c.text()).unwrap_or("").trim().to_string();
            let host = field("HOSTNAME");
            let ip = match host.parse::<IpAddr>() {
                Ok(IpAddr::V4(v4)) => v4.to_ipv6_mapped(),
                Ok(IpAddr::V6(v6)) => v6,
                // With name lookups on, the server only tells us the name.
                Err(_) => Ipv6Addr::UNSPECIFIED,
            };
            Some(Listener {
                client_id: field("UID").parse().ok()?,
                username: if ip.is_unspecified() { host } else { String::new() },
                ip,
                user_agent: field("USERAGENT"),
                referer: field("REFERER"),
                lag: None,
                connected_s: field("CONNECTTIME").parse().unwrap_or(0),
            })
        })
        .collect())
}

/// Steamcast `/status.xml`, in the layout CastIt 9 read.
pub fn steamcast(body: &str, base_url: &str) -> Result<Status> {
    let doc = Document::parse(body).context("server sent invalid XML")?;
    let root = doc.root_element();
    let sources = child(root, "sources").context("not a Steamcast server (no sources)")?;
    let mut all = fields(root);
    let sources = sources.children().filter(|c| c.has_tag_name("source")).map(|s| {
        let mut source = translate(
            fields(s),
            &[
                ("name", "server_name"),
                ("description", "server_description"),
                ("url", "server_url"),
                ("content_type", "server_type"),
                ("meta_song", "title"),
                ("nodes", "listeners"),
                ("max_nodes", "max_listeners"),
                ("tuneins", "listener_connections"),
                ("connect_time", "connected"),
                ("bytes_recv", "total_bytes_read"),
                ("bytes_sent", "total_bytes_sent"),
            ],
        );
        let mount = source.get("mount").and_then(Value::as_str).unwrap_or("").to_string();
        source.insert("listenurl".into(), json!(format!("{base_url}{mount}")));
        source.insert("public".into(), json!(true));
        Value::Object(source)
    });
    all.insert("source".into(), sources.collect());
    Ok(status_from(&Value::Object(all)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHOUTCAST: &str = r#"<?xml version="1.0"?><SHOUTCASTSERVER><STREAMSTATS>
        <TOTALSTREAMS>2</TOTALSTREAMS><ACTIVESTREAMS>1</ACTIVESTREAMS>
        <CURRENTLISTENERS>3</CURRENTLISTENERS><VERSION>2.2.0.107 (osx)</VERSION>
        <STREAM id="1"><CURRENTLISTENERS>3</CURRENTLISTENERS><PEAKLISTENERS>8</PEAKLISTENERS>
        <MAXLISTENERS>32</MAXLISTENERS><SERVERGENRE>Misc</SERVERGENRE><SERVERTITLE>Test</SERVERTITLE>
        <SONGTITLE>A &amp; B</SONGTITLE><STREAMHITS>40</STREAMHITS><STREAMSTATUS>1</STREAMSTATUS>
        <STREAMLISTED>1</STREAMLISTED><STREAMPATH>/highdef</STREAMPATH><BITRATE>320</BITRATE>
        <CONTENT>audio/aacp</CONTENT></STREAM>
        <STREAM id="2"><CURRENTLISTENERS>0</CURRENTLISTENERS><STREAMSTATUS>0</STREAMSTATUS></STREAM>
        </STREAMSTATS></SHOUTCASTSERVER>"#;

    #[test]
    fn reads_shoutcast_v2() {
        let bandwidth = "<SHOUTCASTSERVER><SENT>20480</SENT><RECV>1024</RECV></SHOUTCASTSERVER>";
        let s = shoutcast(SHOUTCAST, Some(bandwidth), "http://h:8000").unwrap();
        assert_eq!((s.listeners, s.sources), (Some(3), Some(1)));
        assert_eq!((s.kbytes_sent, s.kbytes_read), (Some(20), Some(1)));
        let m = &s.mounts[0];
        assert_eq!((m.info.mount.as_str(), m.title.as_str()), ("/stream/1", "A & B"));
        assert_eq!((m.live, m.info.public, m.listener_connections), (true, true, Some(40)));
        assert_eq!(m.info.listen_url, "http://h:8000/stream/1/");
        assert_eq!(m.raw["STREAMPATH"], "/highdef");
        assert!(!s.mounts[1].live);
        assert!(shoutcast("<SHOUTCASTSERVER/>", None, "").is_err());

        let l = shoutcast_listeners(
            "<SHOUTCASTSERVER><LISTENERS><LISTENER><HOSTNAME>192.0.2.7</HOSTNAME>
             <USERAGENT>Winamp</USERAGENT><CONNECTTIME>1337</CONNECTTIME><UID>01234567</UID>
             </LISTENER><LISTENER><HOSTNAME>pc.example.com</HOSTNAME><UID>2</UID></LISTENER>
             </LISTENERS></SHOUTCASTSERVER>",
        )
        .unwrap();
        assert_eq!((l[0].client_id, l[0].connected_s), (1234567, 1337));
        assert_eq!(l[0].ip.to_string(), "::ffff:192.0.2.7");
        assert_eq!(l[1].username, "pc.example.com");
    }

    #[test]
    fn reads_icecast2() {
        let s = icecast_admin(
            r#"<icestats><server_id>Icecast 2.4.4</server_id><listeners>2</listeners>
            <sources>1</sources><listener_connections>9</listener_connections>
            <server_start>Thu, 10 Dec 2026 21:07:11 -0800</server_start>
            <source mount="/live.ogg"><artist>X</artist><title>Y</title><listeners>2</listeners>
            <max_listeners>unlimited</max_listeners><public>1</public><ice-bitrate>128</ice-bitrate>
            <stream_start>Thu, 10 Dec 2026 21:07:17 -0800</stream_start>
            <total_bytes_read>500</total_bytes_read></source></icestats>"#,
        )
        .unwrap();
        assert_eq!(s.server_start.unwrap().to_rfc3339(), "2026-12-11T05:07:11+00:00");
        assert_eq!(s.build, "Icecast 2.4.4");
        let m = &s.mounts[0];
        assert_eq!((m.live, m.info.public, m.bytes_read), (true, true, Some(500)));
        assert_eq!((m.title.as_str(), m.info.bitrate_kbps), ("X - Y", Some(128)));
        assert_eq!(m.info.max_listeners, None);

        // One source is an object, not a list; global counts are not given.
        let s = icecast_public(
            r#"{"icestats":{"server_id":"Icecast 2.4.4","source":{"listeners":4,"title":"T",
            "listenurl":"http://h:8000/a.mp3","stream_start_iso8601":"2026-12-10T21:07:17-0800",
            "dummy":null}}}"#,
        )
        .unwrap();
        assert_eq!((s.listeners, s.sources), (Some(4), Some(1)));
        assert_eq!((s.mounts[0].info.mount.as_str(), s.mounts[0].live), ("/a.mp3", true));
        assert!(icecast_public(r#"{"icestats":{"dummy":null}}"#).unwrap().mounts.is_empty());
        assert!(icecast_public(r#"{"mcaster1stats":{}}"#).is_err());
    }

    #[test]
    fn reads_steamcast() {
        let s = steamcast(
            "<steamcast><version>1.0</version><sources><source><mount>/stream.ogg</mount>
            <name>N</name><nodes>6</nodes><max_nodes>50</max_nodes><tuneins>70</tuneins>
            <connect_time>99</connect_time><bytes_sent>1234</bytes_sent><meta_song>S</meta_song>
            <bitrate>64</bitrate></source></sources></steamcast>",
            "http://h:8000",
        )
        .unwrap();
        let m = &s.mounts[0];
        assert_eq!((m.listeners, m.bytes_sent, m.live), (Some(6), Some(1234), true));
        assert_eq!((m.info.stream_name.as_str(), s.listeners), ("N", Some(6)));
        assert!(steamcast("<html/>", "").is_err());
    }
}
