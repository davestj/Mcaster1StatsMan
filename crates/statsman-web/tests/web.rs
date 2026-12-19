//! Drives the real HTTPS server. Needs STATSMAN_TEST_SOCKET (see README).

use reqwest::{Client, Method, StatusCode, header};
use serde_json::{Value, json};
use statsman_core::config::{Config, Database, Web};
use statsman_core::crypto::Vault;
use statsman_core::db;
use statsman_core::publish::{self, NewUpload, Publisher};
use statsman_web::staff::{self, NewPerson};
use statsman_web::{App, webserver};
use std::time::Duration;

struct Site {
    app: App,
    url: String,
    http: Client,
}

async fn person(db: &sqlx::MySqlPool, username: &str, role: &str, password: &str) {
    let email = format!("{username}@example.com");
    let new = NewPerson { username, email: Some(&email), role, password, temporary: false };
    staff::create(db, new).await.unwrap();
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.app.config_path.parent().unwrap());
    }
}

impl Site {
    async fn start(name: &str) -> Option<Self> {
        Self::start_with(name, true).await
    }

    async fn start_with(name: &str, dave: bool) -> Option<Self> {
        let Ok(socket) = std::env::var("STATSMAN_TEST_SOCKET") else {
            eprintln!("SKIPPED: STATSMAN_TEST_SOCKET is not set");
            return None;
        };
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let id = format!("{name}_{}", std::process::id());
        let dir = std::env::temp_dir().join(format!("statsman_web_{id}"));
        std::fs::create_dir_all(&dir).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let config = Config {
            database: Database {
                socket: Some(socket.into()),
                name: format!("statsman_test_{id}"),
                ..Default::default()
            },
            web: Web { listen: port, ..Default::default() },
            ..Default::default()
        };
        let config_path = dir.join("s.toml");
        config.create(&config_path).unwrap();
        let db = db::setup(&config.database).await.unwrap();
        if dave {
            person(&db, "dave", "admin", "correct horse").await;
        }
        let vault = Vault::open(&dir.join("k.key")).unwrap();
        let app = App {
            vault: vault.clone(),
            publisher: Publisher {
                db: db.clone(),
                config,
                vault,
                data_dir: dir.clone(),
                updates: Default::default(),
            },
            db,
            updates: Default::default(),
            config_path,
            logins: Default::default(),
            pending: Default::default(),
        };
        tokio::spawn(webserver::run(app.clone(), std::future::pending()));
        while tokio::net::TcpStream::connect(port).await.is_err() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Trusts exactly the certificate the server made for itself.
        let cert = std::fs::read(dir.join("web-cert.pem")).unwrap();
        let http = Client::builder()
            .tls_certs_only([reqwest::Certificate::from_pem(&cert).unwrap()])
            .build()
            .unwrap();
        Some(Self { app, url: format!("https://localhost:{}", port.port()), http })
    }

    async fn login_as(&self, body: Value) -> (StatusCode, Option<String>, Value) {
        let url = format!("{}/api/login", self.url);
        let response = self.http.post(url).json(&body).send().await.unwrap();
        let cookie = response.headers().get(header::SET_COOKIE);
        let cookie = cookie.map(|c| c.to_str().unwrap().split(';').next().unwrap().to_string());
        (response.status(), cookie, response.json().await.unwrap_or(Value::Null))
    }

    async fn login(&self, password: &str) -> reqwest::Response {
        self.http
            .post(format!("{}/api/login", self.url))
            .json(&json!({ "username": "dave", "password": password }))
            .send()
            .await
            .unwrap()
    }

    async fn cookie(&self) -> String {
        let response = self.login("correct horse").await;
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
        for flag in ["__Host-statsman=", "; Secure", "; HttpOnly", "; SameSite=Strict"] {
            assert!(cookie.contains(flag), "{cookie}");
        }
        cookie.split(';').next().unwrap().to_string()
    }

    async fn call(
        &self,
        cookie: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = self
            .http
            .request(method, format!("{}/api{path}", self.url))
            .header(header::COOKIE, cookie);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        (response.status(), response.json().await.unwrap_or(Value::Null))
    }

    async fn get(&self, cookie: &str, path: &str) -> Value {
        let (status, body) = self.call(cookie, Method::GET, path, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        body
    }
}

#[tokio::test]
async fn nothing_works_without_login() {
    let Some(site) = Site::start("auth").await else { return };
    let page = site.http.get(&site.url).send().await.unwrap();
    assert!(
        page.headers()["content-security-policy"].to_str().unwrap().contains("script-src 'self'")
    );
    for cookie in ["", "__Host-statsman=", "__Host-statsman=abc"] {
        for (method, path) in [
            (Method::GET, "/me"),
            (Method::GET, "/overview"),
            (Method::GET, "/servers/1/history?hours=6"),
            (Method::GET, "/mounts/1/history?hours=6"),
            (Method::GET, "/mounts/1/songs"),
            (Method::GET, "/listeners"),
            (Method::GET, "/report"),
            (Method::GET, "/events"),
            (Method::GET, "/uploads"),
            (Method::POST, "/uploads"),
            (Method::DELETE, "/uploads/1"),
            (Method::DELETE, "/servers/1"),
            (Method::GET, "/settings"),
            (Method::PUT, "/settings"),
            (Method::POST, "/restart"),
            (Method::GET, "/web"),
            (Method::POST, "/web"),
            (Method::GET, "/staff"),
            (Method::POST, "/staff"),
            (Method::PATCH, "/staff/1"),
            (Method::DELETE, "/staff/1"),
            (Method::POST, "/staff/1/reset"),
            (Method::GET, "/account"),
            (Method::POST, "/account/password"),
            (Method::POST, "/account/passwordless"),
            (Method::POST, "/account/totp/start"),
            (Method::POST, "/account/totp/finish"),
            (Method::DELETE, "/account/totp"),
            (Method::POST, "/account/passkeys/start"),
            (Method::POST, "/account/passkeys/finish"),
            (Method::DELETE, "/account/passkeys/1"),
            (Method::GET, "/templates"),
            (Method::GET, "/rules"),
            (Method::POST, "/rules"),
            (Method::DELETE, "/rules/1"),
            (Method::PATCH, "/uploads/1"),
            (Method::GET, "/uploads/1/preview"),
            (Method::GET, "/wait"),
            (Method::GET, "/no-such-thing"),
            (Method::POST, "/collector"),
            (Method::POST, "/servers"),
            (Method::PATCH, "/servers/1"),
            (Method::POST, "/logout"),
        ] {
            let (status, _) =
                site.call(cookie, method, path, Some(json!({ "running": false }))).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        }
    }
    assert!(db::collector_running(&site.app.db).await.unwrap());

    // Logging out, changing the password and removing the user all end sessions.
    let cookie = site.cookie().await;
    site.get(&cookie, "/me").await;
    site.call(&cookie, Method::POST, "/logout", Some(json!({}))).await;
    assert_eq!(site.call(&cookie, Method::GET, "/me", None).await.0, StatusCode::UNAUTHORIZED);
    let cookie = site.cookie().await;
    staff::reset_login(&site.app.db, 1, "correct horse", false).await.unwrap();
    assert_eq!(site.call(&cookie, Method::GET, "/me", None).await.0, StatusCode::UNAUTHORIZED);
    let cookie = site.cookie().await;
    sqlx::query("UPDATE web_sessions SET expires_at = UTC_TIMESTAMP()")
        .execute(&site.app.db)
        .await
        .unwrap();
    assert_eq!(site.call(&cookie, Method::GET, "/me", None).await.0, StatusCode::UNAUTHORIZED);

    // Guessing gets locked out, even with the right password afterwards.
    for _ in 0..5 {
        assert_eq!(site.login("wrong").await.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(site.login("correct horse").await.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn logged_in_api() {
    let Some(site) = Site::start("api").await else { return };
    let cookie = site.cookie().await;
    let post = |path: &'static str, body| site.call(&cookie, Method::POST, path, Some(body));

    // A form on another web site can only send simple content types.
    let forged = site
        .http
        .post(format!("{}/api/collector", site.url))
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(r#"{"running":false}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let new = json!({ "name": "A", "url": "dnas.example.com:9443", "interval_s": 30,
                      "admin_user": "admin", "admin_password": "topsecret" });
    assert_eq!(post("/servers", new.clone()).await.0, StatusCode::OK);
    let (status, body) = post("/servers", new).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().unwrap().contains("already exists"));
    for bad in [
        json!({ "name": "B", "url": "ftp://x", "interval_s": 30 }),
        json!({ "name": "B", "url": "b.example.com", "interval_s": 1 }),
        json!({ "name": "B", "url": "b.example.com", "interval_s": 30, "admin_user": "x" }),
    ] {
        assert_eq!(post("/servers", bad).await.0, StatusCode::BAD_REQUEST);
    }
    let change = |body| site.call(&cookie, Method::PATCH, "/servers/1", Some(body));
    assert_eq!(change(json!({ "enabled": false, "interval_s": 60 })).await.0, StatusCode::OK);
    assert_eq!(change(json!({ "interval_s": 5 })).await.0, StatusCode::BAD_REQUEST);

    sqlx::raw_sql(
        "INSERT INTO mounts (server_id, mount, is_live, icy2) VALUES (1, '/a', TRUE, '{}');
         INSERT INTO server_samples (server_id, ts, up, listeners, kbytes_sent_delta)
           VALUES (1, UTC_TIMESTAMP(3), TRUE, 7, 3);
         INSERT INTO mount_samples (mount_id, ts, listeners, listener_peak, bytes_sent_delta)
           VALUES (1, UTC_TIMESTAMP(3) - INTERVAL 1 MINUTE, 4, 9, 10),
                  (1, UTC_TIMESTAMP(3), 5, 9, 20);
         INSERT INTO mount_rollups (mount_id, bucket_s, start, samples, listeners_sum, listeners_max)
           VALUES (1, 300, UTC_TIMESTAMP() - INTERVAL 1 HOUR, 4, 10, 6);
         INSERT INTO song_history (mount_id, title, started_at)
           VALUES (1, 'Song', UTC_TIMESTAMP());
         INSERT INTO listener_sessions
           (mount_id, client_id, ip, connected_at, last_seen, disconnected_at) VALUES
           (1, 1, '::ffff:192.0.2.7', UTC_TIMESTAMP(), UTC_TIMESTAMP(), NULL),
           (1, 2, '::ffff:192.0.3.7', UTC_TIMESTAMP(), UTC_TIMESTAMP(), NULL),
           (1, 3, '2001:db8::1', UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP());
         INSERT INTO events (server_id, ts, kind, message)
           VALUES (1, UTC_TIMESTAMP(3), 'down', 'x');",
    )
    .execute(&site.app.db)
    .await
    .unwrap();

    let overview = site.get(&cookie, "/overview").await;
    let server = &overview["servers"][0];
    assert_eq!((&server["listeners"], &server["interval_s"]), (&json!(7), &json!(60)));
    assert_eq!(server["enabled"], json!(false));
    assert_eq!(server["mounts"][0]["listeners"], json!(5));
    assert_eq!(server["mounts"][0]["title"], json!("Song"));
    assert!(!overview.to_string().contains("topsecret") && !overview.to_string().contains("_enc"));

    let raw = site.get(&cookie, "/mounts/1/history?hours=6").await;
    assert_eq!(raw["points"].as_array().unwrap().len(), 2);
    assert_eq!(
        raw["points"][1].as_array().unwrap()[1..],
        [json!(5.0), json!(5), json!(null), json!(20)]
    );
    let summary = site.get(&cookie, "/mounts/1/history?hours=24").await;
    assert_eq!(summary["bucket_s"], json!(300));
    assert_eq!(summary["points"][0].as_array().unwrap()[1..3], [json!(2.5), json!(6)]);
    let sent = &site.get(&cookie, "/servers/1/history?hours=1").await["points"][0][4];
    assert_eq!(*sent, json!(3072));
    for hours in [24, 720, 8760] {
        site.get(&cookie, &format!("/servers/1/history?hours={hours}")).await;
    }
    assert_eq!(site.get(&cookie, "/mounts/1/songs").await[0]["title"], json!("Song"));
    assert_eq!(site.get(&cookie, "/events").await[0]["kind"], json!("down"));
    let report = site.get(&cookie, "/report").await;
    assert_eq!(report["listeners"].as_array().unwrap().len(), 2);
    assert!(!report.to_string().contains("topsecret"));

    let found = |query: &'static str| {
        let (site, cookie) = (&site, &cookie);
        async move {
            let rows = site.get(cookie, &format!("/listeners?{query}")).await;
            rows.as_array()
                .unwrap()
                .iter()
                .map(|r| r["ip"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(found("").await.len(), 3);
    assert_eq!(found("online=true").await.len(), 2);
    assert_eq!(found("ip=192.0.2.0/24").await, ["192.0.2.7"]);
    assert_eq!(found("ip=2001:db8::/32").await, ["2001:db8::1"]);
    let bad = site.call(&cookie, Method::GET, "/listeners?ip=1%27%20OR%201=1", None).await;
    assert_eq!(bad.0, StatusCode::BAD_REQUEST);

    // Any server type can be added, and its ban file changed.
    let ice = json!({ "name": "Ice", "type": "icecast2", "url": "ice.example.com:8000",
                      "interval_s": 30, "ban_file": "web1:/etc/icecast/bans.txt" });
    assert_eq!(post("/servers", ice).await.0, StatusCode::OK);
    let servers = site.get(&cookie, "/overview").await["servers"].clone();
    assert_eq!((&servers[0]["type"], &servers[1]["type"]), (&json!("dnas"), &json!("icecast2")));
    assert_eq!(servers[1]["ban_file"], json!("web1:/etc/icecast/bans.txt"));
    assert_eq!(change(json!({ "ban_file": "web1:/bans" })).await.0, StatusCode::OK);
    assert_eq!(change(json!({ "ban_file": "nonsense" })).await.0, StatusCode::BAD_REQUEST);
    let rule = json!({ "kind": "ban", "address": "192.0.2.7", "server_id": null });
    assert_eq!(post("/rules", rule.clone()).await.0, StatusCode::OK);
    assert_eq!(post("/rules", rule).await.0, StatusCode::BAD_REQUEST);
    let bad = json!({ "kind": "ban", "address": "everyone" });
    assert_eq!(post("/rules", bad).await.0, StatusCode::BAD_REQUEST);
    let rules = site.get(&cookie, "/rules").await;
    assert_eq!(rules[0]["state"][0]["problem"], json!("needs the admin login"));
    assert_eq!(site.call(&cookie, Method::DELETE, "/rules/1", None).await.0, StatusCode::OK);
    assert_eq!(site.get(&cookie, "/rules").await, json!([]));

    // Uploads can be seen, previewed and triggered, but not created.
    let new = NewUpload {
        name: "site",
        template: Some("page.html"),
        server_id: None,
        method: "sftp",
        target: "web1:/x/index.html",
        interval_s: 300,
    };
    publish::add(&site.app.db, &site.app.publisher.templates(), new).await.unwrap();
    assert_eq!(site.get(&cookie, "/uploads").await[0]["target"], json!("web1:/x/index.html"));
    let backup = json!({ "name": "nightly", "template": null, "server_id": null, "method": "scp",
                         "target": "web1:/backups", "interval_s": 86400 });
    assert_eq!(post("/uploads", backup.clone()).await.0, StatusCode::BAD_REQUEST, "no passphrase");
    let mut settings = site.get(&cookie, "/settings").await["settings"].clone();
    assert_eq!(settings["has_backup_passphrase"], json!(false));
    settings["backup_passphrase"] = json!("a long passphrase");
    settings["listener_days"] = json!(30);
    let saved = site.call(&cookie, Method::PUT, "/settings", Some(settings)).await;
    assert_eq!(saved.0, StatusCode::OK, "{}", saved.1);
    let settings = site.get(&cookie, "/settings").await;
    assert_eq!(settings["settings"]["has_backup_passphrase"], json!(true));
    assert_eq!(settings["settings"]["listener_days"], json!(30));
    assert!(!settings.to_string().contains("long passphrase"));
    assert_eq!(post("/uploads", backup).await.0, StatusCode::OK);
    let wrong = json!({ "name": "x", "template": null, "server_id": null, "method": "ftp",
                        "target": "web1:/b", "interval_s": 86400 });
    assert_eq!(post("/uploads", wrong).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(site.get(&cookie, "/uploads").await[0]["kind"], json!("backup"));
    assert_eq!(site.call(&cookie, Method::DELETE, "/uploads/2", None).await.0, StatusCode::OK);
    assert_eq!(site.get(&cookie, "/templates").await[0]["name"], json!("page.html"));
    sqlx::query("UPDATE uploads SET last_run_at = UTC_TIMESTAMP()")
        .execute(&site.app.db)
        .await
        .unwrap();
    let now = Some(json!({ "run_now": true }));
    assert_eq!(site.call(&cookie, Method::PATCH, "/uploads/1", now).await.0, StatusCode::OK);
    assert_eq!(site.get(&cookie, "/uploads").await[0]["waiting"], json!(true));
    let preview = site
        .http
        .get(format!("{}/api/uploads/1/preview", site.url))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    let policy = &preview.headers()["content-security-policy"];
    assert!(policy.to_str().unwrap().starts_with("sandbox;"));
    assert!(preview.text().await.unwrap().contains("Station stats"));

    // Live updates: waits while nothing changes, answers once something does.
    let now = site.get(&cookie, "/wait").await["now"].as_u64().unwrap();
    let path = format!("/wait?since={now}");
    let waiting = site.get(&cookie, &path);
    let change = async {
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(post("/collector", json!({ "running": false })).await.0, StatusCode::OK);
    };
    let started = std::time::Instant::now();
    let (after, ()) = tokio::join!(waiting, change);
    assert!(after["now"].as_u64().unwrap() > now);
    assert!((600..3000).contains(&started.elapsed().as_millis()), "{:?}", started.elapsed());
    assert!(!db::collector_running(&site.app.db).await.unwrap());
}

#[tokio::test]
async fn settings_users_and_deleting() {
    let Some(site) = Site::start("settings").await else { return };
    let cookie = site.cookie().await;
    let call = |method, path: &'static str, body| site.call(&cookie, method, path, body);

    // Settings are read from and written to the file.
    let file = site.app.config_path.clone();
    let mut config = site.app.publisher.config.clone();
    config.database.password = "db-secret".into();
    config.save(&file).unwrap();
    let before = site.get(&cookie, "/settings").await;
    assert!(!before.to_string().contains("db-secret"));
    assert_eq!(before["settings"]["database"]["has_password"], json!(true));
    let mut s = before["settings"].clone();
    s["raw_days"] = json!(30);
    let (status, body) = call(Method::PUT, "/settings", Some(s.clone())).await;
    assert_eq!((status, &body["restart"]), (StatusCode::OK, &json!(false)), "{body}");
    assert_eq!(db::setting(&site.app.db, "raw_days").await.unwrap(), Some(30));

    s["web"]["remote"] = json!(true);
    s["ssh_config"] = json!("/x/ssh");
    let (status, body) = call(Method::PUT, "/settings", Some(s.clone())).await;
    assert_eq!((status, &body["restart"]), (StatusCode::OK, &json!(true)), "{body}"); // ssh_config
    let saved = Config::load(&file).unwrap();
    assert!(saved.web.listen.ip().is_unspecified());
    // The web server moves to the new address by itself.
    tokio::time::sleep(Duration::from_millis(1600)).await;
    assert_eq!(saved.database.password, "db-secret", "unchanged when not sent");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // Anything StatsMan could not start with is refused and not saved.
    let bad = |change: fn(&mut Value)| {
        let mut s = s.clone();
        change(&mut s);
        call(Method::PUT, "/settings", Some(s))
    };
    for (what, result) in [
        ("days", bad(|s| s["raw_days"] = json!(0)).await),
        ("cert", bad(|s| s["web"]["cert"] = json!("/no/such.pem")).await),
        (
            "cert files",
            bad(|s| {
                s["web"]["cert"] = json!("/no/such.pem");
                s["web"]["key"] = json!("/no/such.key");
            })
            .await,
        ),
        ("name", bad(|s| s["database"]["name"] = json!("x`y")).await),
        ("socket", bad(|s| s["database"]["socket"] = json!("/no/such.sock")).await),
    ] {
        assert_eq!(result.0, StatusCode::BAD_REQUEST, "{what}: {}", result.1);
    }
    assert_eq!(Config::load(&file).unwrap().to_text().unwrap(), saved.to_text().unwrap());

    // Another database is created at once, so the restart can use it.
    let name = format!("{}_moved", site.app.publisher.config.database.name);
    s["database"]["name"] = json!(name);
    s["database"]["password"] = json!("");
    assert_eq!(call(Method::PUT, "/settings", Some(s)).await.0, StatusCode::OK);
    let moved = db::connect(&Config::load(&file).unwrap().database).await.unwrap();
    assert_eq!(db::setting(&moved, "raw_days").await.unwrap(), Some(30));
    let count = db::restart_count(&site.app.db).await.unwrap();
    assert_eq!(call(Method::POST, "/restart", Some(json!({}))).await.0, StatusCode::OK);
    assert_eq!(db::restart_count(&site.app.db).await.unwrap(), count + 1);

    // Deleting one server removes all of its data and nothing of the other.
    for name in ["gone", "kept"] {
        let body = json!({ "name": name, "url": format!("{name}.example.com"), "interval_s": 30 });
        assert_eq!(call(Method::POST, "/servers", Some(body)).await.0, StatusCode::OK);
    }
    sqlx::raw_sql(
        "INSERT INTO mounts (server_id, mount, icy2) VALUES (1, '/a', '{}'), (2, '/a', '{}');
         INSERT INTO mount_samples (mount_id, ts)
           SELECT m.id, '2026-01-01' + INTERVAL seq SECOND FROM seq_1_to_6000 JOIN mounts m;
         INSERT INTO server_samples (server_id, ts, up) VALUES (1, NOW(3), 1), (2, NOW(3), 1);
         INSERT INTO song_history (mount_id, title, started_at) VALUES (1, 'x', NOW()), (2, 'x', NOW());
         INSERT INTO events (server_id, ts, kind, message) VALUES (1, NOW(3), 'x', ''), (2, NOW(3), 'x', '');
         INSERT INTO ip_rules (kind, address, server_id) VALUES ('ban', '1.2.3.4', 1), ('ban', '1.2.3.5', NULL);",
    )
    .execute(&site.app.db)
    .await
    .unwrap();
    assert_eq!(call(Method::DELETE, "/servers/1", None).await.0, StatusCode::OK);
    assert_eq!(call(Method::DELETE, "/servers/1", None).await.0, StatusCode::BAD_REQUEST);
    for (table, left) in [
        ("servers", 1),
        ("mounts", 1),
        ("mount_samples", 6000),
        ("server_samples", 1),
        ("song_history", 1),
        ("events", 1),
        ("ip_rules", 1),
    ] {
        let sql = format!("SELECT COUNT(*) FROM {table}");
        let n: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(sql)).fetch_one(&site.app.db).await.unwrap();
        assert_eq!(n, left, "{table}");
    }
}

#[tokio::test]
async fn first_login_must_replace_the_default_password() {
    let Some(site) = Site::start_with("first", false).await else { return };
    let admin = |password| json!({ "username": "admin", "password": password });
    let (status, cookie, _) = site.login_as(admin("changeme")).await;
    assert_eq!(status, StatusCode::OK);
    let cookie = cookie.unwrap();
    assert_eq!(site.get(&cookie, "/me").await["must_change"], json!(true));
    for (method, path) in [
        (Method::GET, "/overview"),
        (Method::GET, "/listeners"),
        (Method::GET, "/staff"),
        (Method::POST, "/rules"),
        (Method::POST, "/account/passkeys/start"),
        (Method::POST, "/account/totp/start"),
    ] {
        let status = site.call(&cookie, method, path, Some(json!({}))).await.0;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }

    // Nobody can open the page to the network before that is done.
    person(&site.app.db, "dave", "admin", "correct horse").await;
    let dave = site.cookie().await;
    let mut settings = site.get(&dave, "/settings").await["settings"].clone();
    settings["web"]["remote"] = json!(true);
    let (status, body) = site.call(&dave, Method::PUT, "/settings", Some(settings)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().unwrap().contains("default password"), "{body}");

    let change = |body| site.call(&cookie, Method::POST, "/account/password", Some(body));
    for wrong in [
        json!({ "password": "long enough" }), // no email
        json!({ "password": "long enough", "email": "nonsense" }),
        json!({ "password": "long enough", "email": "dave@example.com" }), // taken
        json!({ "password": "changeme", "email": "a@example.com" }),
    ] {
        assert_eq!(change(wrong.clone()).await.0, StatusCode::BAD_REQUEST, "{wrong}");
    }
    let good = json!({ "password": "long enough", "email": "a@example.com" });
    assert_eq!(change(good).await.0, StatusCode::OK);
    assert_eq!(site.call(&cookie, Method::GET, "/me", None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(site.login_as(admin("changeme")).await.0, StatusCode::UNAUTHORIZED);
    let by_email = json!({ "username": "a@example.com", "password": "long enough" });
    let (_, cookie, _) = site.login_as(by_email).await;
    let cookie = cookie.unwrap();
    site.get(&cookie, "/overview").await;
    assert_eq!(site.get(&cookie, "/web").await["default_password"], json!(false));

    // A normal change needs the current password.
    let change = |body| site.call(&cookie, Method::POST, "/account/password", Some(body));
    let wrong = json!({ "current": "guess", "password": "another one" });
    assert_eq!(change(wrong).await.0, StatusCode::BAD_REQUEST);
    let right = json!({ "current": "long enough", "password": "another one" });
    assert_eq!(change(right).await.0, StatusCode::OK);
}

#[tokio::test]
async fn staff_and_roles() {
    let Some(site) = Site::start("staff").await else { return };
    let dave = site.cookie().await;
    let admin = |method, path: &'static str, body| site.call(&dave, method, path, body);
    let new = |name: &str, email: &str, role: &str, password: &str| {
        Some(json!({ "username": name, "email": email, "role": role, "password": password }))
    };
    for wrong in [
        new("eve", "", "staff", "temporary 1"),
        new("eve", "eve@example.com", "boss", "temporary 1"),
        new("eve", "eve@example.com", "staff", "short"),
        new("e@e.com", "eve@example.com", "staff", "temporary 1"),
        new("dave", "eve@example.com", "staff", "temporary 1"),
        new("eve", "dave@example.com", "staff", "temporary 1"),
    ] {
        assert_eq!(
            admin(Method::POST, "/staff", wrong.clone()).await.0,
            StatusCode::BAD_REQUEST,
            "{wrong:?}"
        );
    }
    let eve = new("eve", "eve@example.com", "staff", "temporary 1");
    assert_eq!(admin(Method::POST, "/staff", eve).await.0, StatusCode::OK);
    let login = |password: &str| json!({ "username": "eve", "password": password });
    let (_, cookie, _) = site.login_as(login("temporary 1")).await;
    let cookie = cookie.unwrap();
    assert_eq!(site.call(&cookie, Method::GET, "/overview", None).await.0, StatusCode::FORBIDDEN);
    let own = Some(json!({ "password": "eves own password" }));
    assert_eq!(site.call(&cookie, Method::POST, "/account/password", own).await.0, StatusCode::OK);
    let (_, cookie, _) = site.login_as(login("eves own password")).await;
    let eve = cookie.unwrap();

    let id = staff::find(&site.app.db, "eve").await.unwrap().id;
    let (path, reset_path) = (format!("/staff/{id}"), format!("/staff/{id}/reset"));
    let on_eve = |method, body| site.call(&dave, method, &path, body);

    // Staff see the stats and manage bans, and nothing else.
    for path in ["/overview", "/listeners", "/events", "/uploads", "/rules", "/report"] {
        site.get(&eve, path).await;
    }
    let ban = Some(json!({ "kind": "ban", "address": "192.0.2.7", "server_id": null }));
    assert_eq!(site.call(&eve, Method::POST, "/rules", ban).await.0, StatusCode::OK);
    for (method, path) in [
        (Method::GET, "/settings"),
        (Method::GET, "/staff"),
        (Method::PATCH, "/staff/2"),
        (Method::POST, "/web"),
        (Method::POST, "/collector"),
        (Method::POST, "/servers"),
        (Method::POST, "/uploads"),
        (Method::POST, "/restart"),
    ] {
        let body = Some(json!({ "role": "admin", "running": false }));
        assert_eq!(site.call(&eve, method, path, body).await.0, StatusCode::FORBIDDEN, "{path}");
    }

    // There is always an administrator, and nobody can delete themselves.
    for (method, body) in [
        (Method::DELETE, None),
        (Method::PATCH, Some(json!({ "role": "staff" }))),
        (Method::PATCH, Some(json!({ "active": false }))),
    ] {
        assert_eq!(admin(method, "/staff/1", body).await.0, StatusCode::BAD_REQUEST);
    }
    assert!(staff::delete(&site.app.db, 1).await.is_err());
    let people = site.get(&dave, "/staff").await;
    assert_eq!((&people[0]["role"], &people[0]["active"]), (&json!("admin"), &json!(true)));
    assert!(!people.to_string().contains("argon2"));

    // Disabling works at once; a reset brings back a temporary password.
    assert_eq!(on_eve(Method::PATCH, Some(json!({ "active": false }))).await.0, StatusCode::OK);
    assert_eq!(site.call(&eve, Method::GET, "/me", None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(site.login_as(login("eves own password")).await.0, StatusCode::UNAUTHORIZED);
    on_eve(Method::PATCH, Some(json!({ "active": true }))).await;
    let reset = Some(json!({ "password": "temporary 2" }));
    assert_eq!(site.call(&dave, Method::POST, &reset_path, reset).await.0, StatusCode::OK);
    let (_, cookie, _) = site.login_as(login("temporary 2")).await;
    assert_eq!(site.get(&cookie.unwrap(), "/me").await["must_change"], json!(true));
    assert_eq!(on_eve(Method::DELETE, None).await.0, StatusCode::OK);
}

/// What an authenticator app would show.
fn app_code(secret: &str, at: i64) -> String {
    use hmac::{KeyInit, Mac};
    let key = data_encoding::BASE32_NOPAD.decode(secret.as_bytes()).unwrap();
    let mut mac = hmac::Hmac::<sha1::Sha1>::new_from_slice(&key).unwrap();
    mac.update(&(at / 30).to_be_bytes());
    let h = mac.finalize().into_bytes();
    let i = usize::from(h[19] & 15);
    let n = u32::from_be_bytes(h[i..i + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", n % 1_000_000)
}

#[tokio::test]
async fn authenticator_codes_and_passkey_rules() {
    let Some(site) = Site::start("mfa").await else { return };
    let cookie = site.cookie().await;
    let post = |path: &'static str, body| site.call(&cookie, Method::POST, path, Some(body));
    let start = post("/account/totp/start", json!({})).await.1;
    let secret = start["secret"].as_str().unwrap().to_string();
    assert!(start["qr"].as_str().unwrap().contains("<svg"));
    let now = chrono::Utc::now().timestamp();
    let wrong = format!("{:06}", (app_code(&secret, now).parse::<u32>().unwrap() + 1) % 1_000_000);
    let again = post("/account/totp/finish", json!({ "id": start["id"], "code": wrong })).await.1;
    assert_eq!(again["ok"], json!(false));
    let code = app_code(&secret, now);
    let done = post("/account/totp/finish", json!({ "id": again["id"], "code": code })).await.1;
    assert_eq!(done["ok"], json!(true), "{done}");
    let stored: Vec<u8> = sqlx::query_scalar("SELECT totp_secret_enc FROM web_users")
        .fetch_one(&site.app.db)
        .await
        .unwrap();
    assert!(!stored.windows(8).any(|w| w == &secret.as_bytes()[..8]), "stored encrypted");

    // Now the password alone is not enough, and each code works once.
    let login = |code: Option<&str>| json!({ "username": "dave", "password": "correct horse", "code": code });
    let (status, none, body) = site.login_as(login(None)).await;
    assert_eq!((status, none, &body["need_code"]), (StatusCode::OK, None, &json!(true)));
    assert_eq!(site.login_as(login(Some(&code))).await.0, StatusCode::UNAUTHORIZED, "used");
    assert_eq!(site.login_as(login(Some("000000"))).await.1, None);
    let next = app_code(&secret, now + 30);
    let (status, with_code, _) = site.login_as(login(Some(&next))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(with_code.is_some());
    assert_eq!(site.login_as(login(Some(&next))).await.0, StatusCode::UNAUTHORIZED, "replayed");

    // Passkeys: only on a known host name, and never locking oneself out.
    let refused = post("/account/passwordless", json!({ "on": true })).await;
    assert_eq!(refused.0, StatusCode::BAD_REQUEST, "no passkey yet");
    let options = post("/account/passkeys/start", json!({})).await.1;
    let key = &options["options"]["publicKey"];
    assert_eq!(key["rp"]["id"], json!("localhost"));
    assert_eq!(key["authenticatorSelection"]["userVerification"], json!("required"));
    let by_ip = site
        .http
        .post(format!("{}/api/account/passkeys/start", site.url))
        .header(header::HOST, "evil.example.com")
        .header(header::COOKIE, &cookie)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(by_ip.status(), StatusCode::BAD_REQUEST);
    // Someone without a passkey and someone who doesn't exist look the same.
    let begin = |name: &str| {
        site.call("", Method::POST, "/passkey/start", Some(json!({ "username": name })))
    };
    let shape = |(status, v): (StatusCode, Value)| {
        let key = &v["options"]["publicKey"];
        let mut names: Vec<String> = key.as_object().unwrap().keys().cloned().collect();
        names.sort();
        let allowed =
            key["allowCredentials"][0].as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        (status, names, allowed, key["timeout"].clone(), v["id"].as_str().unwrap().len())
    };
    let nobody = begin("nobody").await;
    let credential = nobody.1["options"]["publicKey"]["allowCredentials"].clone();
    assert_eq!(begin("nobody").await.1["options"]["publicKey"]["allowCredentials"], credential);
    assert_eq!(shape(begin("dave").await), shape(nobody));

    // Passwordless: the right password and code are refused too.
    sqlx::raw_sql(
        "INSERT INTO web_passkeys (user_id, name, site, credential) VALUES (1, 'k', 'localhost', '{}');",
    )
    .execute(&site.app.db)
    .await
    .unwrap();
    assert_eq!(post("/account/passwordless", json!({ "on": true })).await.0, StatusCode::OK);
    let later = app_code(&secret, now + 60);
    assert_eq!(site.login_as(login(Some(&later))).await.0, StatusCode::UNAUTHORIZED);
    let last = site.call(&cookie, Method::DELETE, "/account/passkeys/1", None).await;
    assert_eq!(last.0, StatusCode::BAD_REQUEST, "the only way in");
    staff::reset_login(&site.app.db, 1, "correct horse", false).await.unwrap();
    assert!(site.login_as(login(None)).await.1.is_some(), "a reset removes the extras");
}

#[tokio::test]
async fn web_interface_starts_stops_and_moves() {
    let Some(site) = Site::start("switch").await else { return };
    let path = &site.app.config_path;
    let port: u16 = site.url.rsplit(':').next().unwrap().parse().unwrap();
    let open = |port| async move {
        tokio::time::sleep(Duration::from_millis(1600)).await;
        tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok()
    };
    let state = || async { webserver::look(&site.app.db, path).await.unwrap().state };
    assert_eq!(state().await, "on");
    let cookie = site.cookie().await;
    let off = Some(json!({ "running": false }));
    assert_eq!(site.call(&cookie, Method::POST, "/web", off).await.0, StatusCode::OK);
    assert!(!open(port).await);
    assert_eq!(state().await, "off");
    webserver::switch(path, true).unwrap();
    assert!(open(port).await);

    // A busy port is reported, and picked up by itself once it is free.
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let other = busy.local_addr().unwrap();
    let mut config = Config::load(path).unwrap();
    config.web.listen = other;
    config.save(path).unwrap();
    assert!(!open(port).await, "the old port is closed");
    assert!(state().await.starts_with("error: cannot use"), "{}", state().await);
    drop(busy);
    config.web.names = vec!["stats.example.com".into()];
    config.save(path).unwrap();
    assert!(open(other.port()).await);
    assert_eq!(state().await, "on");
    let names = std::fs::read_to_string(path.with_file_name("web-cert.names")).unwrap();
    assert!(names.contains("stats.example.com"), "new certificate for new names");
}

#[tokio::test]
async fn sensitive_changes_need_a_recent_login() {
    let Some(site) = Site::start("confirm").await else { return };
    let cookie = site.cookie().await;
    let post = |path: &'static str, body| site.call(&cookie, Method::POST, path, Some(body));
    let person = json!({ "username": "eve", "email": "eve@example.com", "role": "staff",
                         "password": "temporary 1" });
    sqlx::query("UPDATE web_sessions SET confirmed_at = UTC_TIMESTAMP() - INTERVAL 11 MINUTE")
        .execute(&site.app.db)
        .await
        .unwrap();
    for (method, path) in [
        (Method::POST, "/staff"),
        (Method::PATCH, "/staff/1"),
        (Method::PUT, "/settings"),
        (Method::POST, "/web"),
        (Method::POST, "/restart"),
        (Method::POST, "/servers"),
        (Method::DELETE, "/servers/1"),
        (Method::POST, "/uploads"),
        (Method::POST, "/account/passkeys/start"),
        (Method::DELETE, "/account/totp"),
        (Method::POST, "/account/passwordless"),
    ] {
        let (status, body) = site.call(&cookie, method, path, Some(person.clone())).await;
        assert_eq!((status, &body["confirm"]), (StatusCode::FORBIDDEN, &json!(true)), "{path}");
    }
    // Looking around and everyday work go on.
    site.get(&cookie, "/settings").await;
    assert_eq!(post("/collector", json!({ "running": true })).await.0, StatusCode::OK);

    let wrong = post("/account/confirm", json!({ "password": "guess" })).await;
    assert_eq!(wrong.0, StatusCode::BAD_REQUEST);
    assert_eq!(post("/staff", person.clone()).await.0, StatusCode::FORBIDDEN);
    let right = post("/account/confirm", json!({ "password": "correct horse" })).await;
    assert_eq!(right.1["ok"], json!(true), "{}", right.1);
    assert_eq!(post("/staff", person).await.0, StatusCode::OK);
}

#[tokio::test]
async fn uploads_cannot_overwrite_settings_or_programs() {
    let Some(site) = Site::start("targets").await else { return };
    let cookie = site.cookie().await;
    let add = |target: &str| {
        let body = json!({ "name": target, "template": "page.html", "server_id": null,
                           "method": "sftp", "target": target, "interval_s": 300 });
        site.call(&cookie, Method::POST, "/uploads", Some(body))
    };
    for bad in ["/me/.zshrc", "/me/.ssh/authorized_keys", "web1:/www/shell.php", "/x/a.plist"] {
        assert_eq!(add(bad).await.0, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(add("web1:/var/www/x/html/stats.html").await.0, StatusCode::OK);
    // Not even by editing the database.
    sqlx::query("UPDATE uploads SET host = NULL, path = '/tmp/.statsman-never'")
        .execute(&site.app.db)
        .await
        .unwrap();
    let upload = publish::list(&site.app.db).await.unwrap().remove(0);
    assert!(site.app.publisher.send(&upload).await.unwrap_err().to_string().contains("hidden"));

    let big = json!({ "username": "a".repeat(100_000), "password": "x" });
    assert_eq!(site.login_as(big).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    let page = site.http.get(&site.url).send().await.unwrap();
    for name in ["permissions-policy", "cross-origin-opener-policy", "x-content-type-options"] {
        assert!(page.headers().contains_key(name), "{name}");
    }
}

#[tokio::test]
async fn half_open_connections_do_not_block_others() {
    use tokio::io::AsyncReadExt;
    let Some(site) = Site::start("flood").await else { return };
    let port: u16 = site.url.rsplit(':').next().unwrap().parse().unwrap();
    let mut held = Vec::new();
    for _ in 0..120 {
        held.push(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    // All but the allowed number have been hung up on.
    let mut open = 0;
    for stream in &mut held {
        let mut byte = [0];
        let read = tokio::time::timeout(Duration::from_millis(5), stream.read(&mut byte)).await;
        open += usize::from(read.is_err());
    }
    assert!((1..=40).contains(&open), "{open} still open");
    drop(held);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(site.http.get(&site.url).send().await.unwrap().status(), StatusCode::OK);
}

#[tokio::test]
async fn default_password_is_never_reachable_from_outside() {
    let Some(site) = Site::start_with("locked", false).await else { return };
    let path = &site.app.config_path;
    let mut config = Config::load(path).unwrap();
    let port = config.web.listen.port();
    config.web.listen = ([0, 0, 0, 0], port).into(); // edited by hand
    config.save(path).unwrap();
    tokio::time::sleep(Duration::from_millis(1800)).await;
    // This computer's own network address; no packet is sent to find it.
    let outside = || {
        std::net::UdpSocket::bind("0.0.0.0:0").and_then(|s| {
            s.connect("192.0.2.1:9")?;
            s.local_addr()
        })
    };
    let Ok(address) = outside().map(|a| a.ip()) else { return };
    if address.is_loopback() {
        return;
    }
    let reachable = || async move {
        let connect = tokio::net::TcpStream::connect((address, port));
        matches!(tokio::time::timeout(Duration::from_secs(1), connect).await, Ok(Ok(_)))
    };
    assert!(!reachable().await, "default password still set");
    let admin = staff::find(&site.app.db, "admin").await.unwrap();
    staff::reset_login(&site.app.db, admin.id, "my own password", false).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1800)).await;
    assert!(reachable().await, "opens by itself afterwards");
}
