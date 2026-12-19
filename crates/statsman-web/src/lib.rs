//! HTTPS API and web page for StatsMan.

mod api;
pub mod auth;
pub mod engine;
mod settings;
mod tls;

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum_server::Handle;
use sqlx::MySqlPool;
use statsman_core::config::Web;
use statsman_core::crypto::Vault;
use statsman_core::publish::Publisher;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing::{info, warn};

#[derive(Clone)]
pub struct App {
    pub db: MySqlPool,
    pub vault: Vault,
    pub publisher: Publisher,
    pub updates: watch::Sender<u64>,
    /// The settings file, which the settings screen rewrites.
    pub config_path: PathBuf,
    pub logins: Arc<auth::LoginGuard>,
}

/// Serves until `shutdown` completes. `data_dir` holds the automatic certificate.
pub async fn serve(
    config: &Web,
    data_dir: &Path,
    app: App,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let tls = tls::load(config, data_dir).await?;
    if !auth::any_user(&app.db).await? {
        warn!("nobody can log in to the web page yet: run `statsmand user set <name>`");
    }
    let listener = std::net::TcpListener::bind(config.listen)
        .with_context(|| format!("cannot listen on {}", config.listen))?;
    listener.set_nonblocking(true)?;
    info!("web interface on https://{}", listener.local_addr()?);

    let handle = Handle::new();
    let stopper = handle.clone();
    tokio::spawn(async move {
        shutdown.await;
        // Live-update streams never finish by themselves, so set a limit.
        stopper.graceful_shutdown(Some(Duration::from_secs(2)));
    });
    axum_server::from_tcp_rustls(listener, tls)?
        .handle(handle)
        .serve(router(app).into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    Ok(())
}

fn router(app: App) -> Router {
    pages().nest("/api", api::router(app)).layer(axum::middleware::map_response(secure_headers))
}

/// The same site for the desktop app's own window, without a login.
pub fn local_router(app: App) -> Router {
    pages().nest("/api", api::local_router(app))
}

fn pages() -> Router {
    Router::new()
        .route("/", get(|| file("text/html", include_str!("../ui/index.html"))))
        .route("/app.js", get(|| file("text/javascript", include_str!("../ui/app.js"))))
        .route("/chart.js", get(|| file("text/javascript", include_str!("../ui/chart.js"))))
        .route("/style.css", get(|| file("text/css", include_str!("../ui/style.css"))))
        .layer(DefaultBodyLimit::max(64 * 1024))
}

async fn file(kind: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, format!("{kind}; charset=utf-8"))], body).into_response()
}

async fn secure_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    for (name, value) in [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
             img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CACHE_CONTROL, "no-store"),
    ] {
        // Previews bring their own, stricter policy.
        headers.entry(name).or_insert(HeaderValue::from_static(value));
    }
    response
}
