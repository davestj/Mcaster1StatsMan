//! Logins: Argon2id passwords, random session cookies, guess limiting.

use crate::api::ApiError;
use crate::limits::who;
use crate::{App, totp};
use anyhow::{Result, anyhow};
use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, header};
use axum::middleware::Next;
use axum::response::Response;
use sha2::{Digest, Sha256};
use sqlx::MySqlPool;
use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

/// The __Host- prefix makes browsers insist on HTTPS and this exact host.
const COOKIE: &str = "__Host-statsman";
const SESSION_HOURS: u32 = 24;
pub const MIN_PASSWORD: usize = 10;
const MAX_FAILURES: u32 = 5;
const MAX_STARTS: u32 = 40;
/// How long after proving who you are sensitive changes are possible.
const CONFIRMED_MINUTES: u32 = 10;
const LOCKOUT: Duration = Duration::from_secs(300);

/// Slows down password guessing, per client address.
pub struct LoginGuard {
    failures: Mutex<HashMap<IpAddr, (u32, Instant)>>,
    codes: Mutex<HashMap<u32, (u32, Instant)>>,
    /// Started passkey logins.
    starts: Mutex<HashMap<IpAddr, (u32, Instant)>>,
    /// Each check needs 19 MB and real CPU time; don't let strangers pile them up.
    checks: Semaphore,
}

impl Default for LoginGuard {
    fn default() -> Self {
        Self {
            failures: Mutex::default(),
            codes: Mutex::default(),
            starts: Mutex::default(),
            checks: Semaphore::new(2),
        }
    }
}

/// Counts the attempt up front, so parallel guesses can't slip through.
fn admit<K: Eq + Hash>(failures: &mut HashMap<K, (u32, Instant)>, key: K, max: u32) -> bool {
    failures.retain(|_, (_, last)| last.elapsed() < LOCKOUT);
    let (count, last) = failures.entry(key).or_insert((0, Instant::now()));
    if *count >= max {
        return false;
    }
    *count += 1;
    *last = Instant::now();
    true
}

impl LoginGuard {
    pub fn admit(&self, ip: IpAddr) -> bool {
        admit(&mut self.failures.lock().unwrap(), who(ip), MAX_FAILURES)
    }

    pub fn succeeded(&self, ip: IpAddr) {
        self.failures.lock().unwrap().remove(&who(ip));
    }

    /// Takes back one counted attempt that was not a failure.
    fn forgive(&self, ip: IpAddr) {
        if let Some((count, _)) = self.failures.lock().unwrap().get_mut(&who(ip)) {
            *count = count.saturating_sub(1);
        }
    }

    fn admit_code(&self, user: u32) -> bool {
        admit(&mut self.codes.lock().unwrap(), user, MAX_FAILURES)
    }

    pub fn admit_start(&self, ip: IpAddr) -> bool {
        admit(&mut self.starts.lock().unwrap(), who(ip), MAX_STARTS)
    }

    fn code_succeeded(&self, user: u32) {
        self.codes.lock().unwrap().remove(&user);
    }
}

pub fn hash(password: &str) -> Result<String> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| anyhow!("cannot hash password: {e}"))
}

pub fn verify(password: &str, stored: &str) -> bool {
    PasswordHash::new(stored)
        .is_ok_and(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
}

/// Checks a password without holding up the server.
pub async fn check_password(app: &App, password: String, stored: Option<String>) -> Result<bool> {
    // Unknown users take just as long, so names can't be discovered by timing.
    static DUMMY: LazyLock<String> = LazyLock::new(|| hash("no such user").unwrap_or_default());
    let _permit = app.logins.checks.acquire().await?;
    let known = stored.is_some();
    let good =
        tokio::task::spawn_blocking(move || verify(&password, stored.as_ref().unwrap_or(&DUMMY)))
            .await?;
    Ok(good && known)
}

pub enum LoginResult {
    /// The cookie to set.
    In(String),
    /// Right password; now the authenticator app code is needed.
    NeedCode,
}

#[derive(sqlx::FromRow)]
struct LoginRow {
    id: u32,
    username: String,
    password_hash: String,
    active: bool,
    password_login: bool,
    totp_secret_enc: Option<Vec<u8>>,
    totp_last_step: Option<i64>,
}

/// Checks a user name or email, password and, if set up, the app code.
pub async fn login(
    app: &App,
    ip: IpAddr,
    name: &str,
    password: String,
    code: Option<&str>,
) -> Result<LoginResult, ApiError> {
    if !app.logins.admit(ip) {
        return Err(ApiError::TooMany);
    }
    let found: Option<LoginRow> = sqlx::query_as(
        "SELECT id, username, password_hash, active, password_login, totp_secret_enc,
                totp_last_step
         FROM web_users WHERE username = ? OR email = ?",
    )
    .bind(name.trim())
    .bind(name.trim())
    .fetch_optional(&app.db)
    .await?;
    let good =
        check_password(app, password, found.as_ref().map(|u| u.password_hash.clone())).await?;
    let Some(user) = found.filter(|u| good && u.active && u.password_login) else {
        tracing::warn!("failed web login from {ip}");
        return Err(ApiError::Denied("wrong user name or password"));
    };
    if let Some(sealed) = &user.totp_secret_enc {
        let Some(code) = code.filter(|c| !c.trim().is_empty()) else {
            app.logins.forgive(ip);
            return Ok(LoginResult::NeedCode);
        };
        // Also limited per person: someone who has the password must not get
        // unlimited tries at the code by switching addresses.
        if !app.logins.admit_code(user.id) {
            return Err(ApiError::TooMany);
        }
        let secret = app.vault.decrypt(sealed, &totp_context(&user.username))?;
        let now = chrono::Utc::now().timestamp();
        let step = totp::verify(&secret, code, user.totp_last_step, now)
            .ok_or(ApiError::Denied("wrong code; wait for a new one and try again"))?;
        let used = sqlx::query(
            "UPDATE web_users SET totp_last_step = ?
             WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)",
        )
        .bind(step)
        .bind(user.id)
        .bind(step)
        .execute(&app.db)
        .await?;
        if used.rows_affected() == 0 {
            return Err(ApiError::Denied("that code was already used; wait for a new one"));
        }
        app.logins.code_succeeded(user.id);
    }
    app.logins.succeeded(ip);
    Ok(LoginResult::In(new_session(app, user.id).await?))
}

/// Proves again who is sitting there, before a sensitive change.
pub async fn confirm(
    app: &App,
    ip: IpAddr,
    user: &User,
    password: String,
    code: Option<&str>,
    headers: &HeaderMap,
) -> Result<bool, ApiError> {
    match login(app, ip, &user.name, password, code).await? {
        LoginResult::NeedCode => Ok(false),
        LoginResult::In(_) => {
            confirmed(app, headers).await?;
            Ok(true)
        }
    }
}

pub async fn confirmed(app: &App, headers: &HeaderMap) -> Result<(), ApiError> {
    let token = token(headers).ok_or(ApiError::Denied("please log in"))?;
    sqlx::query("UPDATE web_sessions SET confirmed_at = UTC_TIMESTAMP() WHERE token_hash = ?")
        .bind(token_hash(token))
        .execute(&app.db)
        .await?;
    Ok(())
}

/// What an encrypted authenticator secret is bound to.
pub fn totp_context(username: &str) -> String {
    format!("totp:{}", username.to_lowercase())
}

/// Starts a session and returns its cookie.
pub async fn new_session(app: &App, user_id: u32) -> Result<String, ApiError> {
    let token = random_token()?;
    sqlx::query(
        "INSERT INTO web_sessions (token_hash, user_id, expires_at, confirmed_at)
         VALUES (?, ?, UTC_TIMESTAMP() + INTERVAL ? HOUR, UTC_TIMESTAMP())",
    )
    .bind(token_hash(&token))
    .bind(user_id)
    .bind(SESSION_HOURS)
    .execute(&app.db)
    .await?;
    sqlx::query("UPDATE web_users SET last_login_at = UTC_TIMESTAMP() WHERE id = ?")
        .bind(user_id)
        .execute(&app.db)
        .await?;
    Ok(cookie(&token, SESSION_HOURS * 3600))
}

pub fn random_token() -> Result<String> {
    let mut token = [0u8; 32];
    getrandom::fill(&mut token).map_err(|e| anyhow!("no system randomness: {e}"))?;
    Ok(token.iter().map(|b| format!("{b:02x}")).collect())
}

pub async fn end_sessions(db: &MySqlPool, user_id: u32) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM web_sessions WHERE user_id = ?")
        .bind(user_id)
        .execute(db)
        .await
        .map(|_| ())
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
    /// 0 for the desktop app's own window.
    pub id: u32,
    pub name: String,
    pub admin: bool,
    pub must_change: bool,
    /// The desktop app's own window.
    pub local: bool,
}

/// Middleware in front of every API route except logging in.
pub async fn require_login(
    State(app): State<App>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let token = token(request.headers()).ok_or(ApiError::Denied("please log in"))?;
    let user: Option<(u32, String, String, bool, bool)> = sqlx::query_as(
        "SELECT u.id, u.username, u.role, u.must_change,
                s.confirmed_at > UTC_TIMESTAMP() - INTERVAL ? MINUTE
         FROM web_sessions s JOIN web_users u ON u.id = s.user_id
         WHERE s.token_hash = ? AND s.expires_at > UTC_TIMESTAMP() AND u.active",
    )
    .bind(CONFIRMED_MINUTES)
    .bind(token_hash(token))
    .fetch_optional(&app.db)
    .await?;
    let (id, name, role, must_change, recent) = user.ok_or(ApiError::Denied("please log in"))?;
    let user = User { id, name, admin: role == "admin", must_change, local: false };
    allowed(&user, request.method(), request.uri().path())?;
    if !recent && !user.must_change && sensitive(request.method(), request.uri().path()) {
        return Err(ApiError::Confirm);
    }
    request.extensions_mut().insert(user);
    Ok(next.run(request).await)
}

/// Who may do what. Staff can see all stats and manage bans; everything else
/// that changes something, and everything about people and settings, is for
/// administrators. New routes are therefore closed to staff unless they read.
fn allowed(user: &User, method: &Method, path: &str) -> Result<(), ApiError> {
    let path = path.strip_prefix("/api").unwrap_or(path);
    let own = ["/me", "/logout", "/account"].contains(&path) || path.starts_with("/account/");
    if user.must_change {
        let needed = ["/me", "/logout", "/account", "/account/password"].contains(&path);
        return if needed {
            Ok(())
        } else {
            Err(ApiError::Forbidden("choose your own password first"))
        };
    }
    let private = ["/settings", "/staff", "/web"]
        .iter()
        .any(|p| path == *p || path.starts_with(&format!("{p}/")));
    let bans = path == "/rules" || path.starts_with("/rules/");
    if user.admin || own || bans || (method == Method::GET && !private) {
        Ok(())
    } else {
        Err(ApiError::Forbidden("only administrators can do this"))
    }
}

/// Changes that could hand StatsMan, or the files it can write, to someone
/// else: these need a recent password, code or passkey.
fn sensitive(method: &Method, path: &str) -> bool {
    let path = path.strip_prefix("/api").unwrap_or(path);
    if method == Method::GET || method == Method::HEAD || path.starts_with("/account/confirm") {
        return false;
    }
    // Asks for the current password itself.
    path != "/account/password"
        && ["/settings", "/restart", "/web", "/staff", "/servers", "/uploads", "/account"]
            .iter()
            .any(|p| path == *p || path.starts_with(&format!("{p}/")))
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

    #[test]
    fn roles() {
        let user =
            |admin, must_change| User { id: 1, name: "x".into(), admin, must_change, local: false };
        let can = |u: &User, m: Method, p: &str| allowed(u, &m, p).is_ok();
        let (admin, staff, new) = (user(true, false), user(false, false), user(true, true));
        for (method, path, staff_may) in [
            (Method::GET, "/overview", true),
            (Method::GET, "/api/listeners", true),
            (Method::POST, "/rules", true),
            (Method::DELETE, "/rules/4", true),
            (Method::POST, "/account/password", true),
            (Method::POST, "/logout", true),
            (Method::GET, "/settings", false),
            (Method::GET, "/staff", false),
            (Method::GET, "/staff/2", false),
            (Method::GET, "/web", false),
            (Method::POST, "/web", false),
            (Method::POST, "/collector", false),
            (Method::DELETE, "/servers/1", false),
            (Method::POST, "/uploads", false),
            (Method::POST, "/some/new/route", false),
            (Method::POST, "/accounts", false),
        ] {
            assert!(can(&admin, method.clone(), path), "admin {path}");
            assert_eq!(can(&staff, method.clone(), path), staff_may, "staff {method} {path}");
        }
        assert!(can(&new, Method::POST, "/account/password"));
        assert!(!can(&new, Method::GET, "/listeners"));
        assert!(!can(&new, Method::POST, "/account/passkeys/start"));
    }
}
