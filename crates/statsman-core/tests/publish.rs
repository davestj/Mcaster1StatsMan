//! Sends real files through a private ssh server and restores a real backup.
//! Needs STATSMAN_TEST_SOCKET (see README); skips without it.
#![cfg(unix)]

use sqlx::MySqlPool;
use statsman_core::backup;
use statsman_core::config::{Config, Database};
use statsman_core::crypto::Vault;
use statsman_core::db;
use statsman_core::publish::{self, NewUpload, Publisher};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

struct Ssh(Child);

impl Drop for Ssh {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn keygen(file: &Path) {
    let ok = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(file)
        .status()
        .unwrap();
    assert!(ok.success());
}

/// An ssh server on 127.0.0.1 with its own keys; returns the client config.
fn start_ssh(dir: &Path) -> (Ssh, PathBuf) {
    let (host, user) = (dir.join("host"), dir.join("user"));
    keygen(&host);
    keygen(&user);
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let d = dir.display();
    let server = format!(
        "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host\nAuthorizedKeysFile {d}/user.pub\n\
         StrictModes no\nUsePAM no\nPasswordAuthentication no\nPidFile none\n\
         Subsystem sftp internal-sftp\n"
    );
    std::fs::write(dir.join("sshd_config"), server).unwrap();
    let key = std::fs::read_to_string(dir.join("host.pub")).unwrap();
    std::fs::write(dir.join("known"), format!("[127.0.0.1]:{port} {key}")).unwrap();
    let client = format!(
        "Host web1 stranger\n HostName 127.0.0.1\n Port {port}\n IdentityFile {d}/user\n \
         IdentitiesOnly yes\nHost web1\n UserKnownHostsFile {d}/known\nHost stranger\n \
         UserKnownHostsFile /dev/null\n"
    );
    let config = dir.join("ssh_config");
    std::fs::write(&config, client).unwrap();
    let child = Command::new("/usr/sbin/sshd")
        .args(["-D", "-f"])
        .arg(dir.join("sshd_config"))
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    (Ssh(child), config)
}

async fn run(p: &Publisher, name: &str) -> anyhow::Result<u64> {
    p.send(&publish::find(&p.db, name).await.unwrap()).await
}

async fn add(
    p: &Publisher,
    name: &str,
    template: Option<&str>,
    method: &str,
    target: &str,
) -> anyhow::Result<()> {
    let new = NewUpload { name, template, server_id: None, method, target, interval_s: 300 };
    publish::add(&p.db, &p.templates(), new).await
}

async fn seed(pool: &MySqlPool) {
    sqlx::raw_sql(
        "INSERT INTO servers (name, base_url, last_ok_at) VALUES ('One', 'https://one', UTC_TIMESTAMP());
         INSERT INTO mounts (server_id, mount, is_live, is_public, stream_name, icy2) VALUES
           (1, '/a', TRUE, TRUE, 'Public Station', '{}'),
           (1, '/b', TRUE, FALSE, 'Secret Station', '{}');
         INSERT INTO mount_samples (mount_id, ts, listeners) VALUES
           (1, UTC_TIMESTAMP(3), 5), (2, UTC_TIMESTAMP(3), 100);
         INSERT INTO song_history (mount_id, title, started_at)
           VALUES (1, 'Mötley <Crüe> 🍭', UTC_TIMESTAMP());
         INSERT INTO listener_sessions (mount_id, client_id, ip, user_agent, connected_at, last_seen)
           VALUES (1, 1, '::ffff:192.0.2.77', 'VLC 3', UTC_TIMESTAMP(), UTC_TIMESTAMP());",
    )
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn pages_and_backups_arrive() {
    let Ok(socket) = std::env::var("STATSMAN_TEST_SOCKET") else {
        eprintln!("SKIPPED: STATSMAN_TEST_SOCKET is not set");
        return;
    };
    let dir = std::env::temp_dir().join(format!("statsman pub {}", std::process::id()));
    let ssh_dir = std::env::temp_dir().join(format!("statsman_ssh_{}", std::process::id()));
    let site = ssh_dir.join("site");
    std::fs::create_dir_all(&site).unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    let (_ssh, ssh_config) = start_ssh(&ssh_dir);
    let database = Database {
        socket: Some(socket.clone().into()),
        name: format!("statsman_test_pub_{}", std::process::id()),
        ..Default::default()
    };
    let pool = db::setup(&database).await.unwrap();
    seed(&pool).await;
    let vault = Vault::open(&ssh_dir.join("k.key")).unwrap();
    let p = Publisher {
        db: pool.clone(),
        config: Config {
            database: database.clone(),
            ssh_config: Some(ssh_config),
            ..Default::default()
        },
        vault: vault.clone(),
        data_dir: dir.clone(),
        updates: Default::default(),
    };
    let web = format!("web1:{}", site.display());

    // Pages by both methods, each twice so the file gets replaced.
    for method in ["sftp", "scp"] {
        let file = format!("{method}.html");
        add(&p, method, Some("page.html"), method, &format!("{web}/{file}")).await.unwrap();
        for _ in 0..2 {
            run(&p, method).await.unwrap();
        }
        let page = std::fs::read_to_string(site.join(&file)).unwrap();
        assert!(page.contains("Public Station") && page.contains("Mötley &lt;Crüe&gt; 🍭"));
        assert!(
            page.contains("Secret Station") && page.contains("105") && page.contains("192.0.2.77")
        );
        let mode = std::fs::metadata(site.join(&file)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o664, "{method}");
    }
    let full = p.render("full.html", None).await.unwrap();
    assert!(full.contains("192.0.2.77") && full.contains("VLC 3"));
    assert!(add(&p, "sftp", Some("page.html"), "sftp", "web1:/x").await.is_err(), "same name");
    assert!(add(&p, "x", Some("nope.html"), "sftp", "web1:/x").await.is_err(), "no template");

    // Backups by both methods and locally; folders are created when missing.
    let refused = add(&p, "bad", None, "sftp", "web1:/var/www/x/html/b").await.unwrap_err();
    assert!(refused.to_string().contains("web folder"));
    let early = add(&p, "early", None, "sftp", "web1:/b").await.unwrap_err();
    assert!(early.to_string().contains("passphrase"), "never unencrypted: {early}");
    assert!(backup::set_passphrase(&pool, &vault, "too short").await.is_err());
    backup::set_passphrase(&pool, &vault, "a long passphrase").await.unwrap();
    let local = dir.join("kept/here");
    std::fs::create_dir(site.join("scpb")).unwrap();
    add(&p, "b1", None, "sftp", &format!("{web}/sftpb")).await.unwrap();
    add(&p, "b2", None, "scp", &format!("{web}/scpb")).await.unwrap();
    add(&p, "b3", None, "sftp", local.to_str().unwrap()).await.unwrap();
    for (name, folder) in [("b1", site.join("sftpb")), ("b2", site.join("scpb")), ("b3", local)] {
        run(&p, name).await.unwrap();
        let files: Vec<_> =
            std::fs::read_dir(&folder).unwrap().map(|f| f.unwrap().path()).collect();
        assert_eq!(files.len(), 1, "{files:?}");
        let mode = std::fs::metadata(&files[0]).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{name}");

        // The only test of a backup that counts: restore it.
        let bytes = std::fs::read(&files[0]).unwrap();
        assert!(bytes.starts_with(b"age-encryption.org/v1"), "{name} is encrypted");
        assert!(files[0].to_string_lossy().ends_with(".sql.gz.age"));
        let sql = ssh_dir.join("restore.sql");
        let out = std::fs::File::create(&sql).unwrap();
        backup::open(&bytes[..], "a long passphrase", out).unwrap();
        let copy = format!("{}_{name}", database.name);
        let script = format!(
            "mariadb --no-defaults -S '{socket}' -uroot -e 'CREATE DATABASE {copy}' &&
             mariadb --no-defaults -S '{socket}' -uroot {copy} < '{}'",
            sql.display()
        );
        assert!(Command::new("sh").args(["-c", &script]).status().unwrap().success());
        let restored = db::connect(&Database { name: copy, ..database.clone() }).await.unwrap();
        let title: String = sqlx::query_scalar("SELECT title FROM song_history")
            .fetch_one(&restored)
            .await
            .unwrap();
        assert_eq!(title, "Mötley <Crüe> 🍭");
    }

    // Failures say why, are logged once, and recovery is noticed.
    add(&p, "gone", Some("stats.json"), "sftp", &format!("{web}/later/s.json")).await.unwrap();
    for _ in 0..2 {
        let e = run(&p, "gone").await.unwrap_err().to_string();
        assert!(e.contains("No such file"), "{e}");
    }
    std::fs::create_dir(site.join("later")).unwrap();
    run(&p, "gone").await.unwrap();
    let kinds: String = sqlx::query_scalar("SELECT GROUP_CONCAT(kind ORDER BY id) FROM events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(kinds, "upload_failed,upload_works");
    add(&p, "new", Some("stats.json"), "sftp", "stranger:/tmp/x.json").await.unwrap();
    let e = run(&p, "new").await.unwrap_err().to_string();
    assert!(e.contains("Host key verification failed"), "unknown hosts are refused: {e}");

    let left: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|f| f.unwrap().file_name()).collect();
    assert_eq!(left, ["kept"], "no working files left behind");
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::remove_dir_all(&ssh_dir).unwrap();
}
