//! Logins: Argon2id passwords, random session cookies, guess limiting.

use crate::App;
use crate::api::ApiError;
use anyhow::{Result, anyhow, ensure};
use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, header};
use axum::middleware::Next;
use axum::response::Response;
use sha2::{Digest, Sha256};
use sqlx::MySqlPool;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

/// The __Host- prefix makes browsers insist on HTTPS and this exact host.
const COOKIE: &str = "__Host-statsman";
const SESSION_HOURS: u32 = 24;
const MIN_PASSWORD: usize = 10;
const MAX_FAILURES: u32 = 5;
const LOCKOUT: Duration = Duration::from_secs(300);

/// Slows down password guessing, per client address.
pub struct LoginGuard {
    failures: Mutex<HashMap<IpAddr, (u32, Instant)>>,
    /// Each check needs 19 MB and real CPU time; don't let strangers pile them up.
    checks: Semaphore,
}

impl Default for LoginGuard {
    fn default() -> Self {
        Self { failures: Mutex::default(), checks: Semaphore::new(2) }
    }
}

impl LoginGuard {
    /// Counts the attempt up front, so parallel guesses can't slip through.
    fn admit(&self, ip: IpAddr) -> bool {
        let mut failures = self.failures.lock().unwrap();
        failures.retain(|_, (_, last)| last.elapsed() < LOCKOUT);
        let (count, last) = failures.entry(ip).or_insert((0, Instant::now()));
        if *count >= MAX_FAILURES {
            return false;
        }
        *count += 1;
        *last = Instant::now();
        true
    }

    fn succeeded(&self, ip: IpAddr) {
        self.failures.lock().unwrap().remove(&ip);
    }
}

fn hash(password: &str) -> Result<String> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| anyhow!("cannot hash password: {e}"))
}

fn verify(password: &str, stored: &str) -> bool {
    PasswordHash::new(stored)
        .is_ok_and(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
}

pub async fn any_user(db: &MySqlPool) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM web_users)").fetch_one(db).await
}

/// Creates a user or changes their password, and logs them out everywhere.
pub async fn set_user(db: &MySqlPool, username: &str, password: &str) -> Result<()> {
    let username = username.trim();
    ensure!(!username.is_empty() && username.len() <= 100, "user name must be 1 to 100 letters");
    ensure!(password.chars().count() >= MIN_PASSWORD, "use at least {MIN_PASSWORD} characters");
    let mut tx = db.begin().await?;
    sqlx::query(
        "INSERT INTO web_users (username, password_hash) VALUES (?, ?)
         ON DUPLICATE KEY UPDATE password_hash = VALUES(password_hash)",
    )
    .bind(username)
    .bind(hash(password)?)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE s FROM web_sessions s JOIN web_users u ON u.id = s.user_id WHERE u.username = ?",
    )
    .bind(username)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn remove_user(db: &MySqlPool, username: &str) -> Result<()> {
    let done =
        sqlx::query("DELETE FROM web_users WHERE username = ?").bind(username).execute(db).await?;
    ensure!(done.rows_affected() == 1, "no user called {username}");
    Ok(())
}

/// Checks a login and returns the cookie to set.
pub async fn login(
    app: &App,
    ip: IpAddr,
    username: &str,
    password: String,
) -> Result<String, ApiError> {
    if !app.logins.admit(ip) {
        return Err(ApiError::TooMany);
    }
    let found: Option<(u32, String)> =
        sqlx::query_as("SELECT id, password_hash FROM web_users WHERE username = ?")
            .bind(username)
            .fetch_optional(&app.db)
            .await?;
    // Unknown users take just as long, so names can't be discovered by timing.
    static DUMMY: LazyLock<String> = LazyLock::new(|| hash("no such user").unwrap_or_default());
    let (id, stored) = found.map_or((None, None), |(id, h)| (Some(id), Some(h)));
    let permit = app.logins.checks.acquire().await.map_err(anyhow::Error::from)?;
    let good =
        tokio::task::spawn_blocking(move || verify(&password, stored.as_ref().unwrap_or(&DUMMY)))
            .await
            .map_err(anyhow::Error::from)?;
    drop(permit);
    let Some(id) = id.filter(|_| good) else {
        tracing::warn!("failed web login from {ip}");
        return Err(ApiError::Denied("wrong user name or password"));
    };
    app.logins.succeeded(ip);

    let mut token = [0u8; 32];
    getrandom::fill(&mut token).map_err(|e| anyhow!("no system randomness: {e}"))?;
    let token: String = token.iter().map(|b| format!("{b:02x}")).collect();
    sqlx::query(
        "INSERT INTO web_sessions (token_hash, user_id, expires_at)
         VALUES (?, ?, UTC_TIMESTAMP() + INTERVAL ? HOUR)",
    )
    .bind(token_hash(&token))
    .bind(id)
    .bind(SESSION_HOURS)
    .execute(&app.db)
    .await?;
    Ok(cookie(&token, SESSION_HOURS * 3600))
}

/// Ends the session and returns a cookie that clears the browser's copy.
pub async fn logout(app: &App, headers: &HeaderMap) -> Result<String, ApiError> {
    if let Some(token) = token(headers) {
        sqlx::query("DELETE FROM web_sessions WHERE token_hash = ?")
            .bind(token_hash(token))
            .execute(&app.db)
            .await?;
    }
    Ok(cookie("", 0))
}

fn cookie(value: &str, max_age: u32) -> String {
    format!("{COOKIE}={value}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Strict")
}

fn token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

#[derive(Clone)]
pub struct User {
    pub name: String,
    /// The desktop app's own window.
    pub local: bool,
}

/// Middleware in front of every API route except login.
pub async fn require_login(
    State(app): State<App>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let token = token(request.headers()).ok_or(ApiError::Denied("please log in"))?;
    let user: Option<String> = sqlx::query_scalar(
        "SELECT u.username FROM web_sessions s JOIN web_users u ON u.id = s.user_id
         WHERE s.token_hash = ? AND s.expires_at > UTC_TIMESTAMP()",
    )
    .bind(token_hash(token))
    .fetch_optional(&app.db)
    .await?;
    let user = user.ok_or(ApiError::Denied("please log in"))?;
    request.extensions_mut().insert(User { name: user, local: false });
    Ok(next.run(request).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_locks_after_failures_and_resets_on_success() {
        let (guard, a, b) = (LoginGuard::default(), [1, 1, 1, 1].into(), [2, 2, 2, 2].into());
        assert!((0..5).all(|_| guard.admit(a)));
        assert!(!guard.admit(a));
        assert!(guard.admit(b), "others are not affected");
        guard.succeeded(a);
        assert!(guard.admit(a));
    }

    #[test]
    fn finds_cookie_among_others() {
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, "x=1; __Host-statsman=abc; y=2".parse().unwrap());
        assert_eq!(token(&headers), Some("abc"));
        headers.insert(header::COOKIE, "__Host-statsmanX=abc".parse().unwrap());
        assert_eq!(token(&headers), None);
    }
}
