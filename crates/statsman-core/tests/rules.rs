//! Bans and other server types, end to end against fake servers.
//! Needs STATSMAN_TEST_SOCKET (see README).

use statsman_core::collector::{Collector, Outcome, State};
use statsman_core::config::{Config, Database};
use statsman_core::crypto::Vault;
use statsman_core::db::{self, NewServer, ServerType};
use statsman_core::dnas::Client;
use statsman_core::publish::Publisher;
use statsman_core::rules::{self, Enforcer};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const AUTH: &str = "authorization: Basic YWRtaW46c2VjcmV0"; // admin:secret

type Answers = fn(&str) -> &'static str;

/// Answers by path, requires the login for admin paths, remembers requests.
async fn fake(answers: Answers) -> (String, Arc<Mutex<Vec<String>>>) {
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", socket.local_addr().unwrap());
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = log.clone();
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = socket.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(conn.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap();
            let path = request.split(' ').nth(1).unwrap().to_string();
            let allowed = !path.contains("admin") || request.contains(AUTH);
            let body = if allowed { answers(&path) } else { "" };
            let code = match () {
                () if !allowed => "401 No",
                () if path.contains("dst=") => "302 Found", // like SHOUTcast
                () => "200 OK",
            };
            seen.lock().unwrap().push(path);
            let head = format!(
                "HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = conn.write_all((head + body).as_bytes()).await;
        }
    });
    (url, log)
}

fn dnas(path: &str) -> &'static str {
    if path.starts_with("/status-json") {
        include_str!("fixtures/status.json")
    } else if path.starts_with("/admin/listclients") {
        r#"<mcaster1stats><source><listener id="41"><IP>192.0.2.7</IP></listener>
           <listener id="42"><IP>198.51.100.1</IP></listener></source></mcaster1stats>"#
    } else {
        "<iceresponse><return>1</return></iceresponse>"
    }
}

fn shoutcast(path: &str) -> &'static str {
    if path.starts_with("/statistics") {
        "<SHOUTCASTSERVER><STREAMSTATS><STREAM id=\"1\"><CURRENTLISTENERS>1</CURRENTLISTENERS>
         <STREAMSTATUS>1</STREAMSTATUS><SONGTITLE>S</SONGTITLE></STREAM>
         </STREAMSTATS></SHOUTCASTSERVER>"
    } else if path.contains("viewxml") {
        "<SHOUTCASTSERVER><LISTENERS><LISTENER><HOSTNAME>192.0.2.9</HOSTNAME><UID>77</UID>
         </LISTENER></LISTENERS></SHOUTCASTSERVER>"
    } else {
        "<SHOUTCASTSERVER><SENT>2048</SENT><RECV>4096</RECV></SHOUTCASTSERVER>"
    }
}

fn icecast(path: &str) -> &'static str {
    if path.starts_with("/admin/stats") {
        r#"<icestats><server_id>Icecast 2.4.4</server_id><source mount="/i"><listeners>1</listeners>
           <stream_start>Thu, 10 Dec 2026 21:07:17 -0800</stream_start></source></icestats>"#
    } else {
        r#"<icestats><source mount="/i"><listener><IP>203.0.113.4</IP><UserAgent>VLC</UserAgent>
           <Connected>5</Connected><ID>9</ID></listener></source></icestats>"#
    }
}

fn steamcast(_: &str) -> &'static str {
    "<s><sources><source><mount>/s</mount><nodes>6</nodes><connect_time>9</connect_time></source>
     </sources></s>"
}

#[tokio::test]
async fn all_server_types_and_bans() {
    let Ok(socket) = std::env::var("STATSMAN_TEST_SOCKET") else {
        eprintln!("SKIPPED: STATSMAN_TEST_SOCKET is not set");
        return;
    };
    let dir = std::env::temp_dir().join(format!("statsman_rules_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let database = Database {
        socket: Some(socket.into()),
        name: format!("statsman_test_rules_{}", std::process::id()),
        ..Default::default()
    };
    let pool = db::setup(&database).await.unwrap();
    let vault = Vault::open(&dir.join("k.key")).unwrap();
    let ((d, d_log), (s, s_log)) = (fake(dnas).await, fake(shoutcast).await);
    let ((i, _), (c, _)) = (fake(icecast).await, fake(steamcast).await);
    for (name, server_type, base_url) in [
        ("dnas", ServerType::Dnas, &d),
        ("shout", ServerType::Shoutcast2, &s),
        ("ice", ServerType::Icecast2, &i),
        ("steam", ServerType::Steamcast, &c),
    ] {
        let admin = Some(("admin", "secret"));
        let new = NewServer { name, server_type, base_url, interval_s: 30, admin };
        db::add_server(&pool, &vault, new).await.unwrap();
    }
    let collector = Collector {
        db: pool.clone(),
        vault: vault.clone(),
        client: Client::new().unwrap(),
        updates: Default::default(),
    };
    for (server, (people, known)) in
        db::enabled_servers(&pool).await.unwrap().iter().zip([(2, 2), (1, 1), (1, 1), (6, 0)])
    {
        let mut state = State::load(&pool, server.id).await.unwrap();
        let out = collector.poll(server, &mut state).await.unwrap();
        let Outcome::Up { listeners, live_mounts: 1, sessions } = out else {
            panic!("{}: {out:?}", server.name)
        };
        assert_eq!((listeners, sessions), (people, known), "{}", server.name);
    }
    let errors: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM events").fetch_one(&pool).await.unwrap();
    assert_eq!(errors, 0);

    // Ban a range everywhere; DNAS also gets a ban file that has other entries.
    let file = dir.join("bans.txt");
    std::fs::write(&file, "10.9.9.9\n").unwrap();
    let server = db::find_server(&pool, "dnas").await.unwrap();
    db::set_ban_file(&pool, &server, file.to_str().unwrap()).await.unwrap();
    let ban = rules::add(&pool, "ban", "192.0.2.55/24", None, "abuse").await.unwrap();
    rules::add(&pool, "reserve", "198.51.100.1", None, "").await.unwrap();
    assert!(rules::add(&pool, "ban", "192.0.2.0/24", Some(1), "").await.is_err(), "duplicate");

    let publisher = Publisher {
        db: pool.clone(),
        config: Config { database, ..Default::default() },
        vault: vault.clone(),
        data_dir: dir.clone(),
        updates: Default::default(),
    };
    d_log.lock().unwrap().clear();
    s_log.lock().unwrap().clear();
    let client = Client::new().unwrap();
    let mut enforcer = Enforcer::new(pool.clone(), vault, client, publisher);
    for _ in 0..3 {
        enforcer.check().await.unwrap();
    }
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.starts_with("10.9.9.9\n") && text.contains("\n192.0.2.*\n"), "{text}");
    // Told and kicked once each, and only the banned listener.
    assert_eq!(*d_log.lock().unwrap(), ["/admin/killclient?mount=%2Fcountry-mp3-128&id=41"]);
    assert_eq!(
        *s_log.lock().unwrap(),
        [
            "/admin.cgi?sid=1&mode=bandst&bandst=192.0.2.0&banmsk=0",
            "/admin.cgi?sid=1&mode=ripdst&ripdst=198.51.100.1",
            "/admin.cgi?sid=1&mode=kickdst&kickdst=77",
        ]
    );
    s_log.lock().unwrap().clear();
    rules::remove(&pool, ban).await.unwrap();
    enforcer.check().await.unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "10.9.9.9\n");
    assert_eq!(
        *s_log.lock().unwrap(),
        ["/admin.cgi?sid=1&mode=unbandst&bandst=192.0.2.0&banmsk=0"]
    );
    let kinds: String =
        sqlx::query_scalar("SELECT GROUP_CONCAT(kind) FROM events").fetch_one(&pool).await.unwrap();
    assert_eq!(kinds, "kicked,kicked");
    std::fs::remove_dir_all(&dir).unwrap();
}
