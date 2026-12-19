//! HTTPS API and web page for StatsMan.

mod account;
mod api;
pub mod auth;
pub mod engine;
mod icons;
mod limits;
mod settings;
pub mod staff;
mod tls;
mod totp;
pub mod webserver;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use sqlx::MySqlPool;
use statsman_core::crypto::Vault;
use statsman_core::publish::Publisher;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

#[derive(Clone)]
pub struct App {
    pub db: MySqlPool,
    pub vault: Vault,
    pub publisher: Publisher,
    pub updates: watch::Sender<u64>,
    /// The settings file, which the settings screen rewrites.
    pub config_path: PathBuf,
    pub logins: Arc<auth::LoginGuard>,
    /// Passkey and authenticator set-ups that are halfway.
    pub pending: Arc<account::Pending>,
}

fn router(app: App) -> Router {
    finish(pages().nest("/api", api::router(app)))
}

/// The same site for the desktop app's own window, without a login.
pub fn local_router(app: App) -> Router {
    finish(pages().nest("/api", api::local_router(app)))
}

/// What applies to every answer, on the web and in the desktop app.
fn finish(router: Router) -> Router {
    router
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(axum::middleware::map_response(secure_headers))
        .layer(axum::middleware::from_fn(time_limit))
}

/// Longer than anything here takes, including waiting for news (25 s).
async fn time_limit(request: Request, next: Next) -> Response {
    match tokio::time::timeout(Duration::from_secs(60), next.run(request)).await {
        Ok(response) => response,
        Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
    }
}

fn pages() -> Router {
    Router::new()
        .route("/", get(|| file("text/html", &icons::PAGE)))
        .route("/app.js", get(|| file("text/javascript", include_str!("../ui/app.js"))))
        .route("/chart.js", get(|| file("text/javascript", include_str!("../ui/chart.js"))))
        .route("/style.css", get(|| file("text/css", include_str!("../ui/style.css"))))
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
             img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; \
             object-src 'none'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CACHE_CONTROL, "no-store"),
        (HeaderName::from_static("cross-origin-opener-policy"), "same-origin"),
        (HeaderName::from_static("cross-origin-resource-policy"), "same-origin"),
        (
            HeaderName::from_static("permissions-policy"),
            "camera=(), microphone=(), geolocation=(), payment=(), usb=(), \
             publickey-credentials-get=(self), publickey-credentials-create=(self)",
        ),
    ] {
        // Previews bring their own, stricter policy.
        headers.entry(name).or_insert(HeaderValue::from_static(value));
    }
    response
}
