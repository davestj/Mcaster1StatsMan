//! Drives the real HTTPS server. Needs STATSMAN_TEST_SOCKET (see README).

use reqwest::{Client, Method, StatusCode, header};
use serde_json::{Value, json};
use statsman_core::config::{Config, Database, Web};
use statsman_core::crypto::Vault;
use statsman_core::db;
use statsman_core::publish::{self, NewUpload, Publisher};
use statsman_web::{App, auth, serve};
use std::time::Duration;

struct Site {
    app: App,
    url: String,
    http: Client,
}

impl Site {
    async fn start(name: &str) -> Option<Self> {
        let Ok(socket) = std::env::var("STATSMAN_TEST_SOCKET") else {
            eprintln!("SKIPPED: STATSMAN_TEST_SOCKET is not set");
            return None;
        };
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let id = format!("{name}_{}", std::process::id());
        let dir = std::env::temp_dir().join(format!("statsman_web_{id}"));
        std::fs::create_dir_all(&dir).unwrap();
        let config = Database {
            socket: Some(socket.into()),
            name: format!("statsman_test_{id}"),
            ..Default::default()
        };
        let db = db::setup(&config).await.unwrap();
        let app = App {
            publisher: Publisher {
                db: db.clone(),
                config: Config { database: config, ..Default::default() },
                data_dir: dir.clone(),
                updates: Default::default(),
            },
            db,
            vault: Vault::open(&dir.join("k.key")).unwrap(),
            updates: Default::default(),
            logins: Default::default(),
        };
        auth::set_user(&app.db, "dave", "correct horse").await.unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let web = Web { listen: port, ..Default::default() };
        let served = app.clone();
        let folder = dir.clone();
        tokio::spawn(async move { serve(&web, &folder, served, std::future::pending()).await });
        // Trusts exactly the certificate the server made for itself.
        let cert = loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if tokio::net::TcpStream::connect(port).await.is_ok() {
                break std::fs::read(dir.join("web-cert.pem")).unwrap();
            }
        };
        std::fs::remove_dir_all(&dir).unwrap();
        let http = Client::builder()
            .tls_certs_only([reqwest::Certificate::from_pem(&cert).unwrap()])
            .build()
            .unwrap();
        Some(Self { app, url: format!("https://localhost:{}", port.port()), http })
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
    auth::set_user(&site.app.db, "dave", "correct horse").await.unwrap();
    assert_eq!(site.call(&cookie, Method::GET, "/me", None).await.0, StatusCode::UNAUTHORIZED);
    let cookie = site.cookie().await;
    sqlx::query("UPDATE web_sessions SET expires_at = UTC_TIMESTAMP()")
        .execute(&site.app.db)
        .await
        .unwrap();
    assert_eq!(site.call(&cookie, Method::GET, "/me", None).await.0, StatusCode::UNAUTHORIZED);
    assert!(auth::set_user(&site.app.db, "eve", "short").await.is_err());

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
    let refused = post("/uploads", json!({ "name": "x", "target": "h:/x" })).await.0;
    assert_eq!(refused, StatusCode::METHOD_NOT_ALLOWED);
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
