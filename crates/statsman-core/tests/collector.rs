//! End-to-end: fake DNAS server -> collector -> real MariaDB.
//! Needs a throwaway server: set STATSMAN_TEST_SOCKET to its socket path.

use sqlx::MySqlPool;
use statsman_core::collector::{Collector, Lock, Outcome, State};
use statsman_core::config::Database;
use statsman_core::crypto::Vault;
use statsman_core::{db, dnas};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const STATUS: &str = include_str!("fixtures/status.json");
const AUTH: &str = "authorization: Basic YWRtaW46c2VjcmV0"; // admin:secret

#[derive(Clone, Default)]
struct Fake {
    status: Option<String>,
    listeners: Vec<(u64, &'static str)>,
}

async fn fake_dnas(fake: Arc<Mutex<Fake>>) -> String {
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", socket.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = socket.accept().await.unwrap();
            let fake = fake.lock().unwrap().clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(conn.read_u8().await.unwrap());
                }
                let request = String::from_utf8(request).unwrap();
                let (code, body) = if request.starts_with("GET /status-json.xsl ") {
                    fake.status.map_or((500, String::new()), |s| (200, s))
                } else if !request.contains(AUTH) {
                    (401, String::new())
                } else {
                    assert!(request.contains("/admin/listclients?mount=%2Fcountry-mp3-128"));
                    let list: String = fake
                        .listeners
                        .iter()
                        .map(|(id, ip)| {
                            format!(
                                "<listener id=\"{id}\"><IP>{ip}</IP><UserAgent>O'Brien \
                                 &quot;VLC&quot;</UserAgent><Connected>60</Connected></listener>"
                            )
                        })
                        .collect();
                    (200, format!("<mcaster1stats><source>{list}</source></mcaster1stats>"))
                };
                let head = format!(
                    "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                conn.write_all((head + &body).as_bytes()).await.unwrap();
            });
        }
    });
    url
}

async fn fresh_db(name: &str) -> Option<MySqlPool> {
    let Ok(socket) = std::env::var("STATSMAN_TEST_SOCKET") else {
        eprintln!("SKIPPED: STATSMAN_TEST_SOCKET is not set");
        return None;
    };
    let config = Database {
        socket: Some(socket.into()),
        name: format!("statsman_test_{name}_{}", std::process::id()),
        ..Default::default()
    };
    let pool = db::setup(&config).await.unwrap();
    db::setup(&config).await.expect("setup must be repeatable");
    Some(pool)
}

fn vault(name: &str) -> Vault {
    let path = std::env::temp_dir().join(format!("statsman-{name}-{}.key", std::process::id()));
    let vault = Vault::open(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    vault
}

async fn one<T>(pool: &MySqlPool, sql: &'static str) -> T
where
    T: Send + Unpin + sqlx::Type<sqlx::MySql> + for<'r> sqlx::Decode<'r, sqlx::MySql>,
{
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap_or_else(|e| panic!("{sql}: {e}"))
}

#[tokio::test]
async fn full_story() {
    let Some(pool) = fresh_db("story").await else { return };
    let vault = vault("story");
    let fake = Arc::new(Mutex::new(Fake {
        status: Some(STATUS.into()),
        listeners: vec![(1, "192.0.2.7"), (2, "2001:db8::1")],
    }));
    let url = fake_dnas(fake.clone()).await;
    let login = Some(("admin", "secret"));
    let id = db::add_server(&pool, &vault, "Test 'one'", &url, 10, login).await.unwrap();
    assert!(db::add_server(&pool, &vault, "other", &url, 10, None).await.is_err(), "same URL");
    assert!(db::add_server(&pool, &vault, "fast", "https://x", 1, None).await.is_err());

    let collector = Collector { db: pool.clone(), vault, client: dnas::Client::new().unwrap() };
    let server = db::enabled_servers(&pool).await.unwrap().remove(0);
    let mut state = State::load(&pool, id).await.unwrap();

    // 1. First sample: totals saved, change unknown, idle mount not sampled.
    let out = collector.poll(&server, &mut state).await.unwrap();
    assert!(matches!(out, Outcome::Up { listeners: 2, live_mounts: 1, sessions: 2 }), "{out:?}");
    assert_eq!(one::<i64>(&pool, "SELECT COUNT(*) FROM mounts").await, 2);
    assert_eq!(one::<i64>(&pool, "SELECT COUNT(*) FROM mount_samples").await, 1);
    let first_delta = "SELECT bytes_read_delta IS NULL FROM mount_samples";
    assert!(one::<bool>(&pool, first_delta).await);
    let started = "SELECT CAST(started_at AS CHAR) FROM song_history";
    assert_eq!(one::<String>(&pool, started).await, "2026-12-19 03:37:29");
    let by_subnet = "SELECT COUNT(*) FROM listener_sessions
                     WHERE ip BETWEEN '::ffff:192.0.2.0' AND '::ffff:192.0.2.255'";
    assert_eq!(one::<i64>(&pool, by_subnet).await, 1);
    let agent = "SELECT user_agent FROM listener_sessions LIMIT 1";
    assert_eq!(one::<String>(&pool, agent).await, "O'Brien \"VLC\"");

    // 2. Counters move, the song changes, one listener is replaced.
    {
        let mut f = fake.lock().unwrap();
        f.status = Some(
            STATUS
                .replace("10973724651", "10973725651")
                .replace("Hank Williams", "Robert'); DROP TABLE servers;--"),
        );
        f.listeners = vec![(1, "192.0.2.7"), (3, "198.51.100.9")];
    }
    collector.poll(&server, &mut state).await.unwrap();
    let newest = "SELECT bytes_read_delta FROM mount_samples ORDER BY ts DESC LIMIT 1";
    assert_eq!(one::<i64>(&pool, newest).await, 1000);
    assert_eq!(one::<i64>(&pool, "SELECT COUNT(*) FROM song_history").await, 2);
    let open_songs = "SELECT COUNT(*) FROM song_history WHERE ended_at IS NULL";
    assert_eq!(one::<i64>(&pool, open_songs).await, 1);
    assert_eq!(one::<i64>(&pool, "SELECT COUNT(*) FROM listener_sessions").await, 3);
    let open = "SELECT COUNT(*) FROM listener_sessions WHERE disconnected_at IS NULL";
    assert_eq!(one::<i64>(&pool, open).await, 2);

    // 3. A fresh State (StatsMan restarted) carries on without duplicates.
    let mut state = State::load(&pool, id).await.unwrap();
    collector.poll(&server, &mut state).await.unwrap();
    assert_eq!(one::<i64>(&pool, "SELECT COUNT(*) FROM song_history").await, 2);
    assert_eq!(one::<i64>(&pool, "SELECT COUNT(*) FROM listener_sessions").await, 3);

    // 4. Server fails twice, then returns restarted: one event for each change.
    let good = fake.lock().unwrap().status.take().unwrap();
    for _ in 0..2 {
        let out = collector.poll(&server, &mut state).await.unwrap();
        assert!(matches!(out, Outcome::Down(_)));
    }
    assert!(db::server_statuses(&pool).await.unwrap()[0].last_error.is_some());
    fake.lock().unwrap().status =
        Some(good.replace("10/Dec/2026:21:07:11", "18/Dec/2026:20:00:00").replace("752819", "5"));
    collector.poll(&server, &mut state).await.unwrap();
    let kinds = "SELECT GROUP_CONCAT(kind ORDER BY id) FROM events";
    assert_eq!(one::<String>(&pool, kinds).await, "down,up,restart");
    let newest = "SELECT connections_delta FROM server_samples ORDER BY ts DESC LIMIT 1";
    assert_eq!(one::<i64>(&pool, newest).await, 5);

    // 5. Wrong admin password: stats are still saved, sessions left alone.
    db::set_admin(&pool, &collector.vault, &server, "admin", "wrong").await.unwrap();
    let server = db::enabled_servers(&pool).await.unwrap().remove(0);
    let before = one::<i64>(&pool, open).await;
    let out = collector.poll(&server, &mut state).await.unwrap();
    assert!(matches!(out, Outcome::Up { sessions: 0, .. }));
    assert_eq!(one::<i64>(&pool, open).await, before);
    assert_eq!(one::<String>(&pool, kinds).await, "down,up,restart,listener_error");

    // 6. All mounts gone: nothing stays live or playing.
    fake.lock().unwrap().status = Some(r#"{"mcaster1stats":{"listeners":0}}"#.into());
    collector.poll(&server, &mut state).await.unwrap();
    assert_eq!(one::<i64>(&pool, "SELECT COUNT(*) FROM mounts WHERE is_live").await, 0);
    assert_eq!(one::<i64>(&pool, open_songs).await, 0);
    assert_eq!(one::<i64>(&pool, open).await, 0);
}

#[tokio::test]
async fn start_stop_and_single_collector() {
    let Some(pool) = fresh_db("run").await else { return };
    let fake = Arc::new(Mutex::new(Fake { status: Some(STATUS.into()), listeners: vec![] }));
    let url = fake_dnas(fake).await;
    let vault = vault("run");
    let collector =
        Collector { db: pool.clone(), vault: vault.clone(), client: dnas::Client::new().unwrap() };
    let (quit, quit_rx) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn(async move {
        collector
            .run(async {
                let _ = quit_rx.await;
            })
            .await
    });
    let samples = "SELECT COUNT(*) FROM server_samples";

    // Added while running: picked up without a restart.
    db::add_server(&pool, &vault, "live", &url, 10, None).await.unwrap();
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(one::<i64>(&pool, samples).await, 1);
    assert!(Lock::acquire(&pool).await.is_err(), "second collector must be refused");

    db::set_collector_running(&pool, false).await.unwrap();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(one::<i64>(&pool, samples).await, 1, "no polling while stopped");

    db::set_collector_running(&pool, true).await.unwrap();
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(one::<i64>(&pool, samples).await, 2, "start polls at once");

    quit.send(()).unwrap();
    running.await.unwrap().unwrap();
    Lock::acquire(&pool).await.expect("lock is released on shutdown").release().await;
}
