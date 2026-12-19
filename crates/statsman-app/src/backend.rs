//! Opens the database, then keeps the collector, tray and alerts going.

use anyhow::{Context, Result};
use axum::Router;
use statsman_core::collector::Lock;
use statsman_core::config::Config;
use statsman_core::crypto::Vault;
use statsman_core::db::{self, ServerStatus};
use statsman_core::publish::Publisher;
use statsman_web::App;
use statsman_web::engine::{self, End};
use statsman_web::webserver;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tracing::{info, warn};

const RETRY: Duration = Duration::from_secs(5);

/// What the window can show: the site, or why there isn't one yet.
#[derive(Clone)]
pub enum Site {
    Waiting(String),
    Ready(Router),
}

/// For the tray.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Summary {
    pub collecting: bool,
    pub listeners: i64,
    pub up: usize,
    pub servers: usize,
    /// "on", "off" or "error: why".
    pub web: String,
    pub url: String,
}

pub trait Display: Clone + Send + 'static {
    fn summary(&self, summary: Summary);
    fn alert(&self, title: &str, body: &str);
    /// Start the app again to use new settings.
    fn restart(&self);
}

#[derive(Clone)]
pub struct Backend {
    pub site: Arc<Mutex<Site>>,
    pub app: Arc<Mutex<Option<App>>>,
}

impl Backend {
    pub fn new() -> Self {
        Self {
            site: Arc::new(Mutex::new(Site::Waiting("Starting…".into()))), app: Arc::default()
        }
    }

    pub async fn run(self, config: PathBuf, display: impl Display, quit: watch::Receiver<bool>) {
        let app = loop {
            match open(&config).await {
                Ok(ready) => break ready,
                Err(e) => {
                    warn!("not ready: {e:#}");
                    let text = format!("{e:#}\n\nSettings file: {}", config.display());
                    *self.site.lock().unwrap() = Site::Waiting(text);
                    tokio::time::sleep(RETRY).await;
                }
            }
        };
        *self.app.lock().unwrap() = Some(app.clone());
        *self.site.lock().unwrap() = Site::Ready(statsman_web::local_router(app.clone()));
        // Watching ends when collecting does, which is when the app quits.
        tokio::select! {
            () = collect(app.clone(), quit) => {}
            () = follow(app, display) => {}
        }
    }
}

async fn open(path: &Path) -> Result<App> {
    if !path.exists() {
        Config::default().create(path)?;
    }
    let config = Config::load(path)?;
    let db = db::setup(&config.database).await?;
    let vault = Vault::open(&path.with_extension("key"))?;
    let updates = watch::Sender::default();
    let app = App {
        db: db.clone(),
        vault: vault.clone(),
        publisher: Publisher {
            db,
            config,
            vault,
            data_dir: path.parent().context("settings file has no folder")?.to_path_buf(),
            updates: updates.clone(),
        },
        updates,
        config_path: path.to_path_buf(),
        logins: Default::default(),
        pending: Default::default(),
    };
    Ok(app)
}

/// Collects whenever no background service is doing it already.
async fn collect(app: App, quit: watch::Receiver<bool>) {
    let mut said = false;
    while !*quit.borrow() {
        match Lock::try_acquire(&app.db).await {
            Ok(Some(lock)) => {
                said = false;
                let quit_again = quit.clone();
                let mut quit = quit.clone();
                let stop = async move {
                    let _ = quit.wait_for(|q| *q).await;
                };
                match engine::run(app.clone(), lock, stop).await {
                    // follow() is about to restart the whole app.
                    Ok(End::Restart) => {
                        let mut quit = quit_again;
                        let _ = quit.wait_for(|q| *q).await;
                    }
                    Ok(End::Stopped) => {}
                    Err(e) => warn!("collector ended, will restart: {e:#}"),
                }
            }
            Ok(None) if !said => {
                info!("the background service is collecting");
                said = true;
            }
            Ok(None) => {}
            Err(e) => warn!("database problem, retrying: {e:#}"),
        }
        let mut quit = quit.clone();
        let _ = tokio::time::timeout(RETRY, quit.wait_for(|q| *q)).await;
    }
}

/// Watches the database, so this works no matter who does the collecting.
async fn follow(app: App, display: impl Display) {
    let mut seen = String::new();
    let mut last_event = None;
    let mut restarts = None;
    loop {
        if let Ok(now) = db::restart_count(&app.db).await
            && *restarts.get_or_insert(now) != now
        {
            return display.restart();
        }
        match look(&app, &mut last_event, &display).await {
            Ok((summary, state)) => {
                if state != seen {
                    seen = state;
                    display.summary(summary);
                    app.updates.send_modify(|n| *n += 1);
                }
            }
            Err(e) => tracing::debug!("cannot look for changes: {e:#}"),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn look(
    app: &App,
    last_event: &mut Option<u64>,
    display: &impl Display,
) -> Result<(Summary, String)> {
    let newest: Option<u64> =
        sqlx::query_scalar("SELECT MAX(id) FROM events").fetch_one(&app.db).await?;
    let newest = newest.unwrap_or(0);
    // Only what happens from now on is news.
    let since = last_event.replace(newest).unwrap_or(newest);
    if newest > since {
        let events: Vec<(String, Option<String>, String)> = sqlx::query_as(
            "SELECT e.kind, s.name, e.message FROM events e
             LEFT JOIN servers s ON s.id = e.server_id
             WHERE e.id > ? AND e.id <= ? ORDER BY e.id LIMIT 5",
        )
        .bind(since)
        .bind(newest)
        .fetch_all(&app.db)
        .await?;
        for (kind, server, message) in events {
            display.alert(&headline(&kind, server.as_deref()), &message);
        }
    }
    let statuses = db::server_statuses(&app.db).await?;
    let collecting = db::collector_running(&app.db).await?;
    let web = webserver::look(&app.db, &app.config_path).await?;
    let state = format!("{newest} {collecting} {} {} {statuses:?}", web.state, web.url);
    let mut summary = summarize(collecting, &statuses);
    (summary.web, summary.url) = (web.state, web.url);
    Ok((summary, state))
}

fn summarize(collecting: bool, statuses: &[ServerStatus]) -> Summary {
    let enabled = || statuses.iter().filter(|s| s.enabled);
    let up = || enabled().filter(|s| s.last_error.is_none() && s.last_ok_at.is_some());
    Summary {
        collecting,
        listeners: up().filter_map(|s| s.listeners).sum(),
        up: up().count(),
        servers: enabled().count(),
        ..Default::default()
    }
}

fn headline(kind: &str, server: Option<&str>) -> String {
    let server = server.unwrap_or("StatsMan");
    match kind {
        "down" => format!("{server} is down"),
        "up" => format!("{server} is back"),
        "restart" => format!("{server} was restarted"),
        "listener_error" => format!("{server}: cannot read listeners"),
        "kicked" => format!("{server}: banned listener kicked"),
        "ban_error" => format!("{server}: cannot update bans"),
        "upload_failed" => "Upload failed".into(),
        "upload_works" => "Upload works again".into(),
        other => format!("{server}: {other}"),
    }
}
