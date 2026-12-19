//! The people who can use the web interface.

use crate::App;
use crate::api::{ApiError, ApiResult, bad};
use crate::auth::{self, MIN_PASSWORD, User};
use anyhow::{Context, Result, bail, ensure};
use axum::extract::{Path, State};
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, MySqlConnection, MySqlPool};

pub const DEFAULT_USER: &str = "admin";
pub const DEFAULT_PASSWORD: &str = "changeme";

#[derive(FromRow)]
pub struct Person {
    pub id: u32,
    pub username: String,
    pub email: Option<String>,
    pub role: String,
    pub active: bool,
    pub must_change: bool,
    pub password_login: bool,
    pub has_totp: bool,
    pub passkeys: i64,
    pub last_login_at: Option<DateTime<Utc>>,
}

pub async fn people(db: &MySqlPool) -> sqlx::Result<Vec<Person>> {
    sqlx::query_as(
        "SELECT id, username, email, role, active, must_change, password_login,
                totp_secret_enc IS NOT NULL AS has_totp, last_login_at,
                (SELECT COUNT(*) FROM web_passkeys k WHERE k.user_id = u.id) AS passkeys
         FROM web_users u ORDER BY username",
    )
    .fetch_all(db)
    .await
}

/// Creates admin/changeme if nobody exists yet. It can only be used to choose
/// a new password.
pub async fn make_default_admin(db: &MySqlPool) -> Result<bool> {
    let anyone: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM web_users)").fetch_one(db).await?;
    if anyone {
        return Ok(false);
    }
    sqlx::query("INSERT INTO web_users (username, password_hash, must_change) VALUES (?, ?, TRUE)")
        .bind(DEFAULT_USER)
        .bind(auth::hash(DEFAULT_PASSWORD)?)
        .execute(db)
        .await?;
    Ok(true)
}

pub async fn default_password_in_use(db: &MySqlPool) -> Result<bool> {
    let stored: Option<String> = sqlx::query_scalar(
        "SELECT password_hash FROM web_users WHERE username = ? AND must_change AND active",
    )
    .bind(DEFAULT_USER)
    .fetch_optional(db)
    .await?;
    let Some(stored) = stored else { return Ok(false) };
    Ok(tokio::task::spawn_blocking(move || auth::verify(DEFAULT_PASSWORD, &stored)).await?)
}

fn check_name(name: &str) -> Result<&str> {
    let name = name.trim();
    // No @, so a name can never be mistaken for someone's email.
    let fine = |c: char| c.is_alphanumeric() || "._-".contains(c);
    ensure!(
        (1..=100).contains(&name.chars().count()) && name.chars().all(fine),
        "user names use letters, digits and . _ -"
    );
    Ok(name)
}

pub fn check_email(email: &str) -> Result<&str> {
    let email = email.trim();
    let fine = email.split_once('@').is_some_and(|(name, host)| {
        !name.is_empty() && host.contains('.') && !host.starts_with('.') && !host.ends_with('.')
    });
    let odd = email.contains(|c: char| c.is_whitespace() || c.is_control() || "<>,;\"".contains(c));
    ensure!(
        fine && !odd && email.matches('@').count() == 1 && email.len() <= 255,
        "enter a valid email address"
    );
    Ok(email)
}

pub fn check_password(password: &str) -> Result<()> {
    ensure!(password.chars().count() >= MIN_PASSWORD, "use at least {MIN_PASSWORD} characters");
    Ok(())
}

fn check_role(role: &str) -> Result<()> {
    ensure!(["admin", "staff"].contains(&role), "the role must be admin or staff");
    Ok(())
}

fn friendly(e: sqlx::Error) -> anyhow::Error {
    match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            anyhow::anyhow!("that user name or email is already in use")
        }
        _ => e.into(),
    }
}

pub struct NewPerson<'a> {
    pub username: &'a str,
    pub email: Option<&'a str>,
    pub role: &'a str,
    pub password: &'a str,
    /// The person must choose their own password at first login.
    pub temporary: bool,
}

pub async fn create(db: &MySqlPool, new: NewPerson<'_>) -> Result<()> {
    check_role(new.role)?;
    check_password(new.password)?;
    sqlx::query(
        "INSERT INTO web_users (username, email, role, password_hash, must_change)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(check_name(new.username)?)
    .bind(new.email.map(check_email).transpose()?)
    .bind(new.role)
    .bind(auth::hash(new.password)?)
    .bind(new.temporary)
    .execute(db)
    .await
    .map_err(friendly)?;
    Ok(())
}

pub async fn find(db: &MySqlPool, name: &str) -> Result<Person> {
    let same =
        |p: &Person| p.username.eq_ignore_ascii_case(name) || p.email.as_deref() == Some(name);
    people(db).await?.into_iter().find(same).with_context(|| format!("no user called {name}"))
}

/// Gives a new password and removes the other sign-in methods, for someone
/// who lost their phone or key. Ends all their sessions.
pub async fn reset_login(db: &MySqlPool, id: u32, password: &str, temporary: bool) -> Result<()> {
    check_password(password)?;
    let mut tx = db.begin().await?;
    let done = sqlx::query(
        "UPDATE web_users SET password_hash = ?, must_change = ?, password_login = TRUE,
           totp_secret_enc = NULL, totp_last_step = NULL WHERE id = ?",
    )
    .bind(auth::hash(password)?)
    .bind(temporary)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    ensure!(done.rows_affected() == 1, "there is no such user");
    for sql in
        ["DELETE FROM web_passkeys WHERE user_id = ?", "DELETE FROM web_sessions WHERE user_id = ?"]
    {
        sqlx::query(sql).bind(id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Called before saving a change: someone must always be able to run things.
async fn still_an_admin(tx: &mut MySqlConnection) -> Result<()> {
    // Locks the rows, so two changes at once can't each remove "the other" one.
    let admins: Vec<u32> =
        sqlx::query_scalar("SELECT id FROM web_users WHERE role = 'admin' AND active FOR UPDATE")
            .fetch_all(tx)
            .await?;
    ensure!(!admins.is_empty(), "at least one active administrator is needed");
    Ok(())
}

pub async fn delete(db: &MySqlPool, id: u32) -> Result<()> {
    let mut tx = db.begin().await?;
    let done = sqlx::query("DELETE FROM web_users WHERE id = ?").bind(id).execute(&mut *tx).await?;
    ensure!(done.rows_affected() == 1, "there is no such user");
    still_an_admin(&mut tx).await?;
    tx.commit().await?;
    Ok(())
}

// ---- API, for administrators ----

pub async fn list(State(app): State<App>) -> ApiResult {
    let rows: Vec<Value> = people(&app.db)
        .await?
        .into_iter()
        .map(|p| {
            json!({
                "id": p.id, "username": p.username, "email": p.email, "role": p.role,
                "active": p.active, "must_change": p.must_change, "password": p.password_login,
                "totp": p.has_totp, "passkeys": p.passkeys,
                "last_login": p.last_login_at.map(|t| t.timestamp()),
            })
        })
        .collect();
    Ok(Json(json!(rows)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddPerson {
    username: String,
    email: String,
    role: String,
    password: String,
}

pub async fn add(State(app): State<App>, Json(p): Json<AddPerson>) -> ApiResult {
    let new = NewPerson {
        username: &p.username,
        email: Some(&p.email),
        role: &p.role,
        password: &p.password,
        temporary: true,
    };
    create(&app.db, new).await.map_err(bad)?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangePerson {
    email: Option<String>,
    role: Option<String>,
    active: Option<bool>,
}

pub async fn change(
    State(app): State<App>,
    Path(id): Path<u32>,
    Json(c): Json<ChangePerson>,
) -> ApiResult {
    update(&app.db, id, &c).await.map_err(bad)?;
    Ok(Json(json!({ "ok": true })))
}

async fn update(db: &MySqlPool, id: u32, c: &ChangePerson) -> Result<()> {
    let mut tx = db.begin().await?;
    let exists: Option<u32> =
        sqlx::query_scalar("SELECT id FROM web_users WHERE id = ? FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    if exists.is_none() {
        bail!("there is no such user");
    }
    if let Some(email) = &c.email {
        let sql = "UPDATE web_users SET email = ? WHERE id = ?";
        sqlx::query(sql)
            .bind(check_email(email)?)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(friendly)?;
    }
    if let Some(role) = &c.role {
        check_role(role)?;
        let sql = "UPDATE web_users SET role = ? WHERE id = ?";
        sqlx::query(sql).bind(role).bind(id).execute(&mut *tx).await?;
    }
    if let Some(active) = c.active {
        let sql = "UPDATE web_users SET active = ? WHERE id = ?";
        sqlx::query(sql).bind(active).bind(id).execute(&mut *tx).await?;
        if !active {
            let sql = "DELETE FROM web_sessions WHERE user_id = ?";
            sqlx::query(sql).bind(id).execute(&mut *tx).await?;
        }
    }
    still_an_admin(&mut tx).await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Deserialize)]
pub struct Reset {
    password: String,
}

pub async fn reset(State(app): State<App>, Path(id): Path<u32>, Json(r): Json<Reset>) -> ApiResult {
    reset_login(&app.db, id, &r.password, true).await.map_err(bad)?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn remove(
    State(app): State<App>,
    Extension(me): Extension<User>,
    Path(id): Path<u32>,
) -> ApiResult {
    if me.id == id {
        return Err(ApiError::Bad("you cannot delete yourself".into()));
    }
    delete(&app.db, id).await.map_err(bad)?;
    Ok(Json(json!({ "ok": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_emails() {
        for good in ["dave", "dj.pulse-1", "Jürgen"] {
            assert!(check_name(good).is_ok(), "{good}");
        }
        for bad in ["", " ", "a@b.c", "a b", "<b>", "a\nb"] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        for good in ["a@example.com", "first.last+tag@mail.example.org"] {
            assert!(check_email(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "a",
            "a@b",
            "@example.com",
            "a@.com",
            "a b@example.com",
            "a@b@example.com",
            "a@example.com,b@example.com",
            "a@example.com\r\nBcc: x",
        ] {
            assert!(check_email(bad).is_err(), "{bad}");
        }
    }
}
