//! Each person's own sign-in methods: password, authenticator app, passkeys
//! and security keys. Passkeys cover YubiKeys, phones, Touch ID, Windows Hello
//! and password managers: browsers treat them all the same way.

use crate::api::{ApiError, ApiResult, bad, with_cookie};
use crate::auth::{self, User, totp_context};
use crate::{App, staff, totp};
use anyhow::{Context, anyhow};
use axum::extract::{ConnectInfo, OriginalUri, Path, State};
use axum::http::{HeaderMap, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use statsman_core::config::Config;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Uuid,
};
use webauthn_rs::{Webauthn, WebauthnBuilder};

const PENDING_FOR: Duration = Duration::from_secs(300);
const MAX_PENDING: usize = 500;

enum Step {
    AddPasskey { user: u32, site: String, state: PasskeyRegistration },
    LogIn { user: u32, state: PasskeyAuthentication },
    AddTotp { user: u32, secret: String },
}

/// Remembers the first half of a set-up or passkey login for a few minutes.
#[derive(Default)]
pub struct Pending(Mutex<HashMap<String, (Instant, Step)>>);

impl Pending {
    fn add(&self, step: Step) -> anyhow::Result<String> {
        let id = auth::random_token()?;
        let mut all = self.0.lock().unwrap();
        all.retain(|_, (at, _)| at.elapsed() < PENDING_FOR);
        // Anyone can start a login, so drop the oldest instead of growing.
        if all.len() >= MAX_PENDING
            && let Some(oldest) =
                all.iter().min_by_key(|(_, (at, _))| *at).map(|(id, _)| id.clone())
        {
            all.remove(&oldest);
        }
        all.insert(id.clone(), (Instant::now(), step));
        Ok(id)
    }

    /// Each can be used once, whether it then succeeds or not.
    fn take(&self, id: &str) -> Result<Step, ApiError> {
        let found = self.0.lock().unwrap().remove(id);
        found
            .filter(|(at, _)| at.elapsed() < PENDING_FOR)
            .map(|(_, step)| step)
            .ok_or_else(|| ApiError::Bad("that took too long, please start again".into()))
    }
}

/// The host name in the address bar. Passkeys belong to a name, so it must be
/// one of ours; browsers don't allow them on bare IP addresses.
fn site(app: &App, headers: &HeaderMap, uri: &Uri) -> Result<(String, Webauthn), ApiError> {
    let host = uri
        .authority()
        .map(|a| a.to_string())
        .or_else(|| Some(headers.get(header::HOST)?.to_str().ok()?.to_string()))
        .unwrap_or_default();
    let origin = Url::parse(&format!("https://{host}")).map_err(anyhow::Error::from)?;
    let name = origin.host_str().unwrap_or("").to_ascii_lowercase();
    let web = Config::load(&app.config_path)?.web;
    let known = name == "localhost" || web.names.iter().any(|n| n.eq_ignore_ascii_case(&name));
    if !known || name.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
        return Err(ApiError::Bad(format!(
            "passkeys need a host name that StatsMan knows, and this page is open as \"{name}\". \
             On this computer, use https://localhost:{}. From elsewhere, add the host name in \
             Settings and open that.",
            web.listen.port()
        )));
    }
    let webauthn = WebauthnBuilder::new(&name, &origin)
        .and_then(|b| b.rp_name("Mcaster1StatsMan").build())
        .map_err(|e| anyhow!("passkeys are not available: {e}"))?;
    Ok((name, webauthn))
}

/// Stored keys of one person that work on this site.
async fn keys(app: &App, user: u32, site: &str) -> Result<Vec<(u32, Passkey)>, ApiError> {
    let rows: Vec<(u32, String)> =
        sqlx::query_as("SELECT id, credential FROM web_passkeys WHERE user_id = ? AND site = ?")
            .bind(user)
            .bind(site)
            .fetch_all(&app.db)
            .await?;
    let parse = |(id, text): (u32, String)| Ok((id, serde_json::from_str(&text)?));
    rows.into_iter().map(parse).collect()
}

fn only_web(user: &User) -> Result<(), ApiError> {
    if user.local {
        return Err(ApiError::Bad("open the web page in a browser and log in to do this".into()));
    }
    Ok(())
}

// ---- logging in with a passkey ----

#[derive(Deserialize)]
pub struct StartLogin {
    username: String,
}

pub async fn passkey_login_start(
    State(app): State<App>,
    ConnectInfo(from): ConnectInfo<SocketAddr>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Json(body): Json<StartLogin>,
) -> ApiResult {
    if !app.logins.admit_start(from.ip()) {
        return Err(ApiError::TooMany);
    }
    let (site, webauthn) = site(&app, &headers, &uri)?;
    let name = body.username.trim();
    let user: Option<u32> =
        sqlx::query_scalar("SELECT id FROM web_users WHERE (username = ? OR email = ?) AND active")
            .bind(name)
            .bind(name)
            .fetch_optional(&app.db)
            .await?;
    let keys = match user {
        Some(user) => keys(&app, user, &site).await?,
        None => Vec::new(),
    };
    match user {
        Some(user) if !keys.is_empty() => start_passkey(&app, &webauthn, user, keys),
        _ => decoy(&app, &site, name),
    }
}

fn start_passkey(
    app: &App,
    webauthn: &Webauthn,
    user: u32,
    keys: Vec<(u32, Passkey)>,
) -> ApiResult {
    let keys: Vec<Passkey> = keys.into_iter().map(|(_, key)| key).collect();
    let (options, state) = webauthn
        .start_passkey_authentication(&keys)
        .map_err(|e| anyhow!("cannot start passkey login: {e}"))?;
    let id = app.pending.add(Step::LogIn { user, state })?;
    let mut options = serde_json::to_value(options)?;
    // Nothing that differs between a real answer and a decoy.
    if let Some(key) = options.get_mut("publicKey").and_then(Value::as_object_mut) {
        key.retain(|name, _| {
            ["challenge", "timeout", "rpId", "allowCredentials", "userVerification"]
                .contains(&name.as_str())
        });
        for allowed in
            key.get_mut("allowCredentials").and_then(Value::as_array_mut).into_iter().flatten()
        {
            if let Some(allowed) = allowed.as_object_mut() {
                allowed.remove("transports");
            }
        }
    }
    Ok(Json(json!({ "id": id, "options": options })))
}

/// For unknown people and those without a passkey: looks like the real thing
/// but can never succeed, so strangers learn nothing about who exists.
fn decoy(app: &App, site: &str, name: &str) -> ApiResult {
    let challenge = data_encoding::HEXLOWER
        .decode(auth::random_token()?.as_bytes())
        .context("a random number is hexadecimal")?;
    // The same name always gets the same key, as a real person would.
    let key = app.vault.fingerprint(&format!("decoy {site} {}", name.to_lowercase()));
    let text = |bytes: &[u8]| data_encoding::BASE64URL_NOPAD.encode(bytes);
    Ok(Json(json!({
        "id": auth::random_token()?,
        "options": { "publicKey": {
            "challenge": text(&challenge), "timeout": 300000, "rpId": site,
            "allowCredentials": [{ "type": "public-key", "id": text(&key) }],
            "userVerification": "required",
        }},
    })))
}

#[derive(Deserialize)]
pub struct FinishLogin {
    id: String,
    credential: PublicKeyCredential,
}

pub async fn passkey_login_finish(
    State(app): State<App>,
    ConnectInfo(from): ConnectInfo<SocketAddr>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Json(body): Json<FinishLogin>,
) -> Result<Response, ApiError> {
    let user = check_passkey(&app, from.ip(), &uri, &headers, &body).await?;
    Ok(with_cookie(auth::new_session(&app, user).await?))
}

/// Returns whose passkey it was.
async fn check_passkey(
    app: &App,
    ip: IpAddr,
    uri: &Uri,
    headers: &HeaderMap,
    body: &FinishLogin,
) -> Result<u32, ApiError> {
    if !app.logins.admit(ip) {
        return Err(ApiError::TooMany);
    }
    let refused = || ApiError::Denied("that passkey was not accepted");
    let (site, webauthn) = site(app, headers, uri)?;
    // A decoy ends here, with the same answer as a wrong passkey.
    let Ok(Step::LogIn { user, state }) = app.pending.take(&body.id) else {
        return Err(refused());
    };
    let result = webauthn.finish_passkey_authentication(&body.credential, &state).map_err(|e| {
        tracing::warn!("failed passkey login from {ip}: {e}");
        refused()
    })?;
    // Still there, and still active? Both may have changed in the meantime.
    let active: Option<bool> = sqlx::query_scalar("SELECT active FROM web_users WHERE id = ?")
        .bind(user)
        .fetch_optional(&app.db)
        .await?;
    let mut stored = keys(app, user, &site).await?;
    let used = stored.iter_mut().find(|(_, key)| key.cred_id() == result.cred_id());
    let (Some(true), Some((id, key))) = (active, used) else {
        return Err(refused());
    };
    key.update_credential(&result);
    sqlx::query(
        "UPDATE web_passkeys SET credential = ?, last_used_at = UTC_TIMESTAMP() WHERE id = ?",
    )
    .bind(serde_json::to_string(key)?)
    .bind(*id)
    .execute(&app.db)
    .await?;
    app.logins.succeeded(ip);
    Ok(user)
}

// ---- confirming a sensitive change ----

#[derive(Deserialize)]
pub struct Confirm {
    password: String,
    code: Option<String>,
}

pub async fn confirm(
    State(app): State<App>,
    ConnectInfo(from): ConnectInfo<SocketAddr>,
    Extension(me): Extension<User>,
    headers: HeaderMap,
    Json(body): Json<Confirm>,
) -> ApiResult {
    let code = body.code.as_deref();
    let done = auth::confirm(&app, from.ip(), &me, body.password, code, &headers)
        .await
        // 401 would mean "logged out" to the page.
        .map_err(|e| match e {
            ApiError::Denied(why) => ApiError::Bad(why.replace("user name or ", "")),
            e => e,
        })?;
    Ok(Json(json!({ "ok": done, "need_code": !done })))
}

pub async fn confirm_start(
    State(app): State<App>,
    Extension(me): Extension<User>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Json(Empty {}): Json<Empty>,
) -> ApiResult {
    let (site, webauthn) = site(&app, &headers, &uri)?;
    let keys = keys(&app, me.id, &site).await?;
    if keys.is_empty() {
        return Err(ApiError::Bad("you have no passkey for this site".into()));
    }
    start_passkey(&app, &webauthn, me.id, keys)
}

pub async fn confirm_finish(
    State(app): State<App>,
    ConnectInfo(from): ConnectInfo<SocketAddr>,
    Extension(me): Extension<User>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Json(body): Json<FinishLogin>,
) -> ApiResult {
    let user = check_passkey(&app, from.ip(), &uri, &headers, &body).await;
    if !matches!(user, Ok(user) if user == me.id) {
        return Err(ApiError::Bad("that passkey was not accepted".into()));
    }
    auth::confirmed(&app, &headers).await?;
    Ok(Json(json!({ "ok": true })))
}

// ---- my account ----

#[derive(sqlx::FromRow)]
struct KeyRow {
    id: u32,
    name: String,
    site: String,
    created_at: DateTime<Utc>,
    last_used_at: Option<DateTime<Utc>>,
}

pub async fn get(
    State(app): State<App>,
    Extension(me): Extension<User>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> ApiResult {
    only_web(&me)?;
    let (email, role, password_login, totp): (Option<String>, String, bool, bool) = sqlx::query_as(
        "SELECT email, role, password_login, totp_secret_enc IS NOT NULL
         FROM web_users WHERE id = ?",
    )
    .bind(me.id)
    .fetch_one(&app.db)
    .await?;
    let keys: Vec<KeyRow> = sqlx::query_as(
        "SELECT id, name, site, created_at, last_used_at FROM web_passkeys
         WHERE user_id = ? ORDER BY id",
    )
    .bind(me.id)
    .fetch_all(&app.db)
    .await?;
    let keys: Vec<Value> = keys
        .into_iter()
        .map(|k| {
            json!({
                "id": k.id, "name": k.name, "site": k.site, "created": k.created_at.timestamp(),
                "last_used": k.last_used_at.map(|t| t.timestamp()),
            })
        })
        .collect();
    let problem = match site(&app, &headers, &uri) {
        Err(ApiError::Bad(why)) => Some(why),
        _ => None,
    };
    Ok(Json(json!({
        "user": me.name, "email": email, "role": role, "must_change": me.must_change,
        "password": password_login, "totp": totp, "passkeys": keys, "passkey_problem": problem,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewPassword {
    /// Not needed for a temporary one, which was just typed in to get here.
    current: Option<String>,
    password: String,
    email: Option<String>,
}

pub async fn password(
    State(app): State<App>,
    Extension(me): Extension<User>,
    Json(body): Json<NewPassword>,
) -> Result<Response, ApiError> {
    only_web(&me)?;
    staff::check_password(&body.password).map_err(bad)?;
    let (stored, has_email, password_login): (String, bool, bool) = sqlx::query_as(
        "SELECT password_hash, email IS NOT NULL, password_login FROM web_users WHERE id = ?",
    )
    .bind(me.id)
    .fetch_one(&app.db)
    .await?;
    // Someone who only uses passkeys has no current password to give.
    if !me.must_change && password_login {
        let current = body.current.unwrap_or_default();
        if !auth::check_password(&app, current, Some(stored.clone())).await? {
            return Err(ApiError::Bad("the current password is wrong".into()));
        }
    }
    if auth::check_password(&app, body.password.clone(), Some(stored)).await? {
        return Err(ApiError::Bad("choose a password different from the old one".into()));
    }
    let email = body.email.as_deref().filter(|e| !e.trim().is_empty());
    let email = email.map(staff::check_email).transpose().map_err(bad)?;
    if email.is_none() && !has_email {
        return Err(ApiError::Bad("enter your email address".into()));
    }
    let hash = auth::hash(&body.password)?;
    sqlx::query(
        "UPDATE web_users SET password_hash = ?, must_change = FALSE, email = COALESCE(?, email)
         WHERE id = ?",
    )
    .bind(hash)
    .bind(email)
    .bind(me.id)
    .execute(&app.db)
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            ApiError::Bad("that email is already in use".into())
        }
        _ => e.into(),
    })?;
    // Anyone else who was logged in with the old password is out.
    auth::end_sessions(&app.db, me.id).await?;
    Ok(with_cookie(auth::new_session(&app, me.id).await?))
}

#[derive(Deserialize)]
pub struct Passwordless {
    on: bool,
}

pub async fn passwordless(
    State(app): State<App>,
    Extension(me): Extension<User>,
    Json(body): Json<Passwordless>,
) -> ApiResult {
    only_web(&me)?;
    let done = sqlx::query(
        "UPDATE web_users SET password_login = ?
         WHERE id = ? AND (? OR EXISTS (SELECT 1 FROM web_passkeys WHERE user_id = ?))",
    )
    .bind(!body.on)
    .bind(me.id)
    .bind(!body.on)
    .bind(me.id)
    .execute(&app.db)
    .await?;
    let off: bool = sqlx::query_scalar("SELECT NOT password_login FROM web_users WHERE id = ?")
        .bind(me.id)
        .fetch_one(&app.db)
        .await?;
    if done.rows_affected() == 0 && off != body.on {
        return Err(ApiError::Bad("add a passkey or security key first".into()));
    }
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct Empty {}

pub async fn totp_start(
    State(app): State<App>,
    Extension(me): Extension<User>,
    Json(Empty {}): Json<Empty>,
) -> ApiResult {
    only_web(&me)?;
    let secret = totp::new_secret()?;
    let picture = totp::qr(&secret, &me.name)?;
    let id = app.pending.add(Step::AddTotp { user: me.id, secret: secret.clone() })?;
    Ok(Json(json!({ "id": id, "secret": secret, "qr": picture })))
}

#[derive(Deserialize)]
pub struct FinishTotp {
    id: String,
    code: String,
}

/// Saved only once a code proves the app has the right secret.
pub async fn totp_finish(
    State(app): State<App>,
    Extension(me): Extension<User>,
    Json(body): Json<FinishTotp>,
) -> ApiResult {
    let secret = match app.pending.take(&body.id)? {
        Step::AddTotp { user, secret } if user == me.id => secret,
        _ => return Err(ApiError::Bad("please start again".into())),
    };
    let Some(step) = totp::verify(&secret, &body.code, None, Utc::now().timestamp()) else {
        // A typing mistake should not mean scanning the code again.
        let id = app.pending.add(Step::AddTotp { user: me.id, secret })?;
        return Ok(Json(json!({ "ok": false, "id": id })));
    };
    sqlx::query("UPDATE web_users SET totp_secret_enc = ?, totp_last_step = ? WHERE id = ?")
        .bind(app.vault.encrypt(&secret, &totp_context(&me.name))?)
        .bind(step)
        .bind(me.id)
        .execute(&app.db)
        .await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn totp_remove(State(app): State<App>, Extension(me): Extension<User>) -> ApiResult {
    only_web(&me)?;
    sqlx::query("UPDATE web_users SET totp_secret_enc = NULL, totp_last_step = NULL WHERE id = ?")
        .bind(me.id)
        .execute(&app.db)
        .await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn passkey_add_start(
    State(app): State<App>,
    Extension(me): Extension<User>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Json(Empty {}): Json<Empty>,
) -> ApiResult {
    only_web(&me)?;
    let (site, webauthn) = site(&app, &headers, &uri)?;
    let have: Vec<_> =
        keys(&app, me.id, &site).await?.iter().map(|(_, key)| key.cred_id().clone()).collect();
    // A fixed, meaningless number for this person, as the standard asks for.
    let digest = Sha256::digest(format!("statsman user {} on {site}", me.id));
    let handle = Uuid::from_slice(&digest[..16]).context("16 bytes")?;
    let (options, state) = webauthn
        .start_passkey_registration(handle, &me.name, &me.name, Some(have))
        .map_err(|e| anyhow!("cannot add a passkey: {e}"))?;
    let id = app.pending.add(Step::AddPasskey { user: me.id, site, state })?;
    Ok(Json(json!({ "id": id, "options": options })))
}

#[derive(Deserialize)]
pub struct FinishPasskey {
    id: String,
    name: String,
    credential: RegisterPublicKeyCredential,
}

pub async fn passkey_add_finish(
    State(app): State<App>,
    Extension(me): Extension<User>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Json(body): Json<FinishPasskey>,
) -> ApiResult {
    let (here, webauthn) = site(&app, &headers, &uri)?;
    let state = match app.pending.take(&body.id)? {
        Step::AddPasskey { user, site, state } if user == me.id && site == here => state,
        _ => return Err(ApiError::Bad("please start again".into())),
    };
    let key = webauthn
        .finish_passkey_registration(&body.credential, &state)
        .map_err(|e| ApiError::Bad(format!("that passkey cannot be used: {e}")))?;
    let name: String = body.name.trim().chars().take(100).collect();
    sqlx::query("INSERT INTO web_passkeys (user_id, name, site, credential) VALUES (?, ?, ?, ?)")
        .bind(me.id)
        .bind(if name.is_empty() { "Passkey" } else { &name })
        .bind(here)
        .bind(serde_json::to_string(&key)?)
        .execute(&app.db)
        .await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn passkey_remove(
    State(app): State<App>,
    Extension(me): Extension<User>,
    Path(id): Path<u32>,
) -> Result<Response, ApiError> {
    only_web(&me)?;
    let mut tx = app.db.begin().await?;
    let password_login: bool =
        sqlx::query_scalar("SELECT password_login FROM web_users WHERE id = ? FOR UPDATE")
            .bind(me.id)
            .fetch_one(&mut *tx)
            .await?;
    sqlx::query("DELETE FROM web_passkeys WHERE id = ? AND user_id = ?")
        .bind(id)
        .bind(me.id)
        .execute(&mut *tx)
        .await?;
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM web_passkeys WHERE user_id = ?")
        .bind(me.id)
        .fetch_one(&mut *tx)
        .await?;
    if left == 0 && !password_login {
        return Err(ApiError::Bad(
            "this is your only way to log in; turn the password back on first".into(),
        ));
    }
    tx.commit().await?;
    Ok(Json(json!({ "ok": true })).into_response())
}
