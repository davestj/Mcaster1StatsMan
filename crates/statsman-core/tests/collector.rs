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

fn server<'a>(
    name: &'a str,
    base_url: &'a str,
    interval_s: u32,
    admin: Option<(&'a str, &'a str)>,
) -> db::NewServer<'a> {
    db::NewServer { name, server_type: db::ServerType::Dnas, base_url, interval_s, admin }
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
    let id = db::add_server(&pool, &vault, server("Test 'one'", &url, 10, login)).await.unwrap();
    assert!(
        db::add_server(&pool, &vault, server("other", &url, 10, None)).await.is_err(),
        "same URL"
    );
    assert!(db::add_server(&pool, &vault, server("fast", "https://x", 1, None)).await.is_err());

    let collector = Collector {
        db: pool.clone(),
        vault,
        client: dnas::Client::new().unwrap(),
        updates: Default::default(),
    };
    let polled = db::enabled_servers(&pool).await.unwrap().remove(0);
    let mut state = State::load(&pool, id).await.unwrap();

    // 1. First sample: totals saved, change unknown, idle mount not sampled.
    let out = collector.poll(&polled, &mut state).await.unwrap();
    assert!(matches!(out, Outcome::Up { listeners: 2, live_mounts: 1, sessions: 2 }), "{out:?}");
    assert_eq!(one::<i64>(&pool, "SELECT COUNT(*) FROM mounts").await, 2);
    assert_eq!(one::<i64>(&pool, "SELECT COUNT(*) FROM mount_samples").await, 1);
    let first_delta = "SELECT bytes_read_delta IS NULL FROM mount_samples";
    assert!(one::<bool>(&pool, first_delta).await);
    let started = "SELECT CAST(started_at AS CHAR) FROM song_history";
    assert_eq!(one::<String>(&pool, started).await, "2026-12-19 03:37:29");
    let source =
        "SELECT JSON_VALUE(data, '$.source_ip') FROM mount_latest ORDER BY mount_id LIMIT 1";
    assert_eq!(one::<String>(&pool, source).await, "192.0.2.1");
    let host = "SELECT JSON_VALUE(data, '$.host') FROM server_latest";
    assert_eq!(one::<String>(&pool, host).await, "dnas.example.com");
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
    collector.poll(&polled, &mut state).await.unwrap();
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
    collector.poll(&polled, &mut state).await.unwrap();
    assert_eq!(one::<i64>(&pool, "SELECT COUNT(*) FROM song_history").await, 2);
    assert_eq!(one::<i64>(&pool, "SELECT COUNT(*) FROM listener_sessions").await, 3);

    // 4. Server fails twice, then returns restarted: one event for each change.
    let good = fake.lock().unwrap().status.take().unwrap();
    for _ in 0..2 {
        let out = collector.poll(&polled, &mut state).await.unwrap();
        assert!(matches!(out, Outcome::Down(_)));
    }
    assert!(db::server_statuses(&pool).await.unwrap()[0].last_error.is_some());
    fake.lock().unwrap().status =
        Some(good.replace("10/Dec/2026:21:07:11", "18/Dec/2026:20:00:00").replace("752819", "5"));
    collector.poll(&polled, &mut state).await.unwrap();
    let kinds = "SELECT GROUP_CONCAT(kind ORDER BY id) FROM events";
    assert_eq!(one::<String>(&pool, kinds).await, "down,up,restart");
    let newest = "SELECT connections_delta FROM server_samples ORDER BY ts DESC LIMIT 1";
    assert_eq!(one::<i64>(&pool, newest).await, 5);

    // 5. Wrong admin password: stats are still saved, sessions left alone.
    db::set_admin(&pool, &collector.vault, &polled, "admin", "wrong").await.unwrap();
    let polled = db::enabled_servers(&pool).await.unwrap().remove(0);
    let before = one::<i64>(&pool, open).await;
    let out = collector.poll(&polled, &mut state).await.unwrap();
    assert!(matches!(out, Outcome::Up { sessions: 0, .. }));
    assert_eq!(one::<i64>(&pool, open).await, before);
    assert_eq!(one::<String>(&pool, kinds).await, "down,up,restart,listener_error");

    // 6. All mounts gone: nothing stays live or playing.
    fake.lock().unwrap().status = Some(r#"{"mcaster1stats":{"listeners":0}}"#.into());
    collector.poll(&polled, &mut state).await.unwrap();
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
    let collector = Collector {
        db: pool.clone(),
        vault: vault.clone(),
        client: dnas::Client::new().unwrap(),
        updates: Default::default(),
    };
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
    db::add_server(&pool, &vault, server("live", &url, 10, None)).await.unwrap();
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

#[tokio::test]
async fn summaries_match_raw_data_and_old_detail_is_deleted() {
    use chrono::{DateTime, Utc};
    use statsman_core::maintenance;
    let Some(pool) = fresh_db("rollup").await else { return };
    let vault = vault("rollup");
    maintenance::run(&pool, Utc::now()).await.expect("empty database is fine");
    db::add_server(&pool, &vault, server("s", "https://x", 30, None)).await.unwrap();
    sqlx::raw_sql(
        "INSERT INTO mounts (server_id, mount, icy2) VALUES (1, '/a', '{}');
         INSERT INTO server_samples (server_id, ts, up, listeners, kbytes_sent_delta)
           SELECT 1, '2026-01-01 00:00:00' + INTERVAL seq*60 SECOND, seq % 10 != 0,
                  IF(seq % 10 = 0, NULL, seq % 7), 2 FROM seq_0_to_4319;
         INSERT INTO mount_samples (mount_id, ts, listeners, bytes_sent_delta)
           SELECT 1, '2026-01-01 00:00:00' + INTERVAL seq*60 SECOND, seq % 7, 10
           FROM seq_0_to_4319;",
    )
    .execute(&pool)
    .await
    .unwrap();
    let at = |s: &str| -> DateTime<Utc> { s.parse().unwrap() };
    let count = "SELECT COUNT(*) FROM mount_rollups";

    // Day 3, 12:04: that hour and day are unfinished. Running twice changes nothing.
    for _ in 0..2 {
        maintenance::run(&pool, at("2026-01-03T12:04:00Z")).await.unwrap();
        assert_eq!(one::<i64>(&pool, count).await, 60 * 12 + 60 + 2);
    }
    maintenance::run(&pool, at("2026-01-04T00:02:00Z")).await.unwrap();
    assert_eq!(one::<i64>(&pool, count).await, 72 * 12 + 72 + 3);

    for bucket in ["300", "3600", "86400"] {
        let sums: (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT CAST(SUM(samples) AS SIGNED), CAST(SUM(listeners_sum) AS SIGNED),
                    MAX(listeners_max), CAST(SUM(bytes_sent) AS SIGNED)
             FROM mount_rollups WHERE bucket_s = ?",
        )
        .bind(bucket)
        .fetch_one(&pool)
        .await
        .unwrap();
        let want: i64 = (0..4320).map(|s| s % 7).sum();
        assert_eq!(sums, (4320, want, 6, 43200), "bucket {bucket}");
        let up: (i64, i64) = sqlx::query_as(
            "SELECT CAST(SUM(polls) AS SIGNED), CAST(SUM(polls_up) AS SIGNED)
             FROM server_rollups WHERE bucket_s = ?",
        )
        .bind(bucket)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(up, (4320, 3888), "bucket {bucket}");
    }

    // Two weeks after day 2: exactly the first two days of detail are gone.
    maintenance::run(&pool, at("2026-01-17T00:00:00Z")).await.unwrap();
    assert_eq!(one::<i64>(&pool, "SELECT COUNT(*) FROM mount_samples").await, 1440);
    assert_eq!(one::<i64>(&pool, "SELECT COUNT(*) FROM server_samples").await, 1440);
    maintenance::run(&pool, at("2026-06-01T00:00:00Z")).await.unwrap();
    assert_eq!(one::<i64>(&pool, count).await, 72 + 3, "hourly and daily are kept");
}

#[tokio::test]
async fn old_listener_addresses_are_forgotten() {
    use chrono::{DateTime, Utc};
    use statsman_core::maintenance;
    let Some(pool) = fresh_db("forget").await else { return };
    let vault = vault("forget");
    db::add_server(&pool, &vault, server("s", "https://x", 30, None)).await.unwrap();
    sqlx::raw_sql(
        "INSERT INTO mounts (server_id, mount, icy2) VALUES (1, '/a', '{}');
         INSERT INTO listener_sessions
           (mount_id, client_id, ip, connected_at, last_seen, disconnected_at) VALUES
           (1, 1, '::ffff:192.0.2.1', '2025-01-01', '2025-01-01', '2025-01-01'),
           (1, 2, '::ffff:192.0.2.2', '2025-01-01', '2026-06-01', NULL),
           (1, 3, '::ffff:192.0.2.3', '2025-09-01', '2025-09-01', '2025-09-01');
         INSERT INTO events (server_id, ts, kind, message) VALUES
           (1, '2025-01-01', 'kicked', '192.0.2.1 from /a'), (1, '2025-01-01', 'down', 'x'),
           (1, '2025-09-01', 'kicked', '192.0.2.3 from /a');
         INSERT INTO ip_rules (kind, address, created_at) VALUES ('ban', '192.0.2.1', '2025-01-01');",
    )
    .execute(&pool)
    .await
    .unwrap();
    let now: DateTime<Utc> = "2026-06-01T00:00:00Z".parse().unwrap();
    let left = "SELECT GROUP_CONCAT(client_id ORDER BY client_id) FROM listener_sessions";
    maintenance::run(&pool, now).await.unwrap();
    assert_eq!(
        one::<String>(&pool, left).await,
        "2,3",
        "a year by default, and never who is online"
    );
    assert_eq!(one::<i64>(&pool, "SELECT COUNT(*) FROM events").await, 2);
    assert_eq!(one::<i64>(&pool, "SELECT COUNT(*) FROM ip_rules").await, 1, "bans stay");
    db::set_setting(&pool, "listener_days", 30).await.unwrap();
    maintenance::run(&pool, now).await.unwrap();
    assert_eq!(one::<String>(&pool, left).await, "2");
}
