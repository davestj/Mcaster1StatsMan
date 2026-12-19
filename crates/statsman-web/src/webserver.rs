//! Runs the HTTPS server and follows the settings file: starting, stopping and
//! changing it works without touching the rest of StatsMan.

use crate::api::{ApiResult, bad};
use crate::limits::Limited;
use crate::{App, router, staff, tls};
use anyhow::{Context, Result};
use axum::Json;
use axum::extract::State;
use axum_server::Handle;
use serde::Deserialize;
use serde_json::json;
use sqlx::MySqlPool;
use statsman_core::config::{Config, Web};
use statsman_core::db;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};
use tokio::task::JoinHandle;
use tracing::{info, warn};

const CHECK: Duration = Duration::from_millis(700);
const RETRY: Duration = Duration::from_secs(10);
/// Where the state is kept, because the desktop app and the background
/// service can be two programs: "on", "off" or "error: why".
const STATE: &str = "web_state";

struct Running {
    config: Web,
    handle: Handle<SocketAddr>,
    task: JoinHandle<()>,
}

impl Running {
    async fn start(config: Web, app: App) -> Result<Self> {
        let certificate = tls::load(&config, &app.publisher.data_dir).await?;
        let listener = std::net::TcpListener::bind(config.listen)
            .with_context(|| format!("cannot use {}", config.listen))?;
        listener.set_nonblocking(true)?;
        let handle = Handle::new();
        let mut server = axum_server::from_tcp_rustls(listener, certificate.tls.clone())?
            .handle(handle.clone())
            .map(Limited::new);
        // Nobody may hold a connection open by never finishing a request.
        let http = server.http_builder();
        http.http1().header_read_timeout(Duration::from_secs(10));
        http.http2()
            .max_concurrent_streams(50)
            .keep_alive_interval(Duration::from_secs(20))
            .keep_alive_timeout(Duration::from_secs(10));
        let server = server.serve(router(app).into_make_service_with_connect_info::<SocketAddr>());
        let task = tokio::spawn(async move {
            tokio::select! {
                result = server => if let Err(e) = result {
                    warn!("web interface ended: {e}");
                },
                () = certificate.keep_fresh() => {}
            }
        });
        info!("web interface on https://{}", config.listen);
        Ok(Self { config, handle, task })
    }

    async fn stop(self) {
        // Pages waiting for news never finish by themselves, so set a limit.
        self.handle.graceful_shutdown(Some(Duration::from_secs(2)));
        let _ = self.task.await;
        info!("web interface stopped");
    }
}

/// Never fails because of the web server: collecting must go on regardless.
pub async fn run(app: App, shutdown: impl Future<Output = ()>) -> Result<()> {
    let db = app.db.clone();
    let mut running: Option<Running> = None;
    let work = async {
        let mut wanted = Config::load(&app.config_path)?.web;
        if let Err(e) = first_admin(&app).await {
            warn!("cannot create the first web login: {e:#}");
        }
        let mut read_at = modified(&app.config_path);
        let mut failed: Option<(Web, Instant)> = None;
        let mut state = String::new();
        let mut locked = false;
        loop {
            let now = modified(&app.config_path);
            if now != read_at {
                read_at = now;
                match Config::load(&app.config_path) {
                    Ok(config) => wanted = config.web,
                    Err(e) => warn!("cannot read changed settings: {e:#}"),
                }
            }
            // Whoever logs in first with the default password owns StatsMan, so
            // until it is changed only this computer may try, whatever the
            // settings file says.
            if !wanted.listen.ip().is_loopback() || locked {
                let default = staff::default_password_in_use(&db).await.unwrap_or(true);
                if default && !locked {
                    warn!(
                        "the web interface stays on this computer until the default password is changed"
                    );
                }
                locked = default;
            }
            let wanted = if locked { only_here(&wanted) } else { wanted.clone() };
            let fits = running
                .as_ref()
                .is_some_and(|r| wanted.enabled && r.config == wanted && !r.task.is_finished());
            if !fits && let Some(old) = running.take() {
                old.stop().await;
            }
            let wait = failed.as_ref().is_some_and(|(w, at)| *w == wanted && at.elapsed() < RETRY);
            let mut new_state = None;
            if !wanted.enabled {
                (failed, new_state) = (None, Some("off".to_string()));
            } else if running.is_none() && !wait {
                match start(&app, &wanted).await {
                    Ok(started) => {
                        (running, failed) = (Some(started), None);
                        new_state = Some("on".to_string());
                    }
                    Err(e) => {
                        if failed.is_none() {
                            warn!("web interface cannot start, will retry: {e:#}");
                        }
                        failed = Some((wanted.clone(), Instant::now()));
                        new_state = Some(format!("error: {e:#}"));
                    }
                }
            }
            if let Some(new) = new_state.filter(|new| *new != state)
                && db::set_text_setting(&db, STATE, &new).await.is_ok()
            {
                state = new;
                app.updates.send_modify(|n| *n += 1);
            }
            tokio::time::sleep(CHECK).await;
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    };
    tokio::select! {
        result = work => result?,
        () = shutdown => {}
    }
    if let Some(running) = running {
        running.stop().await;
    }
    let _ = db::set_text_setting(&db, STATE, "off").await;
    Ok(())
}

async fn start(app: &App, web: &Web) -> Result<Running> {
    Running::start(web.clone(), app.clone()).await
}

async fn first_admin(app: &App) -> Result<()> {
    if staff::make_default_admin(&app.db).await? {
        warn!(
            "created the web login {} with password {}: log in and change it",
            staff::DEFAULT_USER,
            staff::DEFAULT_PASSWORD
        );
    }
    Ok(())
}

fn only_here(web: &Web) -> Web {
    let mut web = web.clone();
    if !web.listen.ip().is_loopback() {
        web.listen = SocketAddr::from(([127, 0, 0, 1], web.listen.port()));
    }
    web
}

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Turns the web interface on or off in the settings file.
pub fn switch(path: &Path, on: bool) -> Result<()> {
    let mut config = Config::load(path)?;
    if config.web.enabled != on {
        config.web.enabled = on;
        config.save(path)?;
    }
    Ok(())
}

pub struct Status {
    pub enabled: bool,
    /// "on", "off", or "error: why".
    pub state: String,
    pub url: String,
    pub remote: bool,
    pub default_password: bool,
}

pub async fn look(db: &MySqlPool, path: &Path) -> Result<Status> {
    let web = Config::load(path)?.web;
    let remote = !web.listen.ip().is_loopback();
    let name = web.names.iter().find(|n| remote && n.parse::<std::net::IpAddr>().is_err());
    Ok(Status {
        enabled: web.enabled,
        state: db::text_setting(db, STATE).await?.unwrap_or_else(|| "off".into()),
        url: format!("https://{}:{}", name.map_or("localhost", String::as_str), web.listen.port()),
        remote,
        default_password: staff::default_password_in_use(db).await?,
    })
}

pub async fn status(State(app): State<App>) -> ApiResult {
    let s = look(&app.db, &app.config_path).await?;
    Ok(Json(json!({
        "enabled": s.enabled, "state": s.state, "url": s.url, "remote": s.remote,
        "default_password": s.default_password,
        "default_user": staff::DEFAULT_USER, "default_pass": staff::DEFAULT_PASSWORD,
    })))
}

#[derive(Deserialize)]
pub struct Switch {
    running: bool,
}

pub async fn set_running(State(app): State<App>, Json(s): Json<Switch>) -> ApiResult {
    switch(&app.config_path, s.running).map_err(bad)?;
    Ok(Json(json!({ "ok": true })))
}
