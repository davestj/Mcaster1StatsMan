//! Sends pages and backups where they belong, on schedule.
//!
//! Uses the system's own sftp and scp, so your keys, ssh agent, host aliases
//! and known hosts just work and no passwords are stored.

use crate::crypto::Vault;
use crate::report::{Report, Templates};
use crate::{backup, config, db};
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use sqlx::{FromRow, MySqlPool};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::watch;
use tracing::{info, warn};

const CHECK: Duration = Duration::from_secs(10);
const PAGE_TIMEOUT: Duration = Duration::from_secs(90);
const BACKUP_TIMEOUT: Duration = Duration::from_secs(3600);
/// Servers often block addresses that open ssh connections too quickly.
const BETWEEN_CONNECTIONS: Duration = Duration::from_secs(10);
const MIN_INTERVAL_S: u32 = 60;

#[derive(Debug, Clone, FromRow)]
pub struct Upload {
    pub id: u32,
    pub name: String,
    pub kind: String,
    pub template: Option<String>,
    pub server_id: Option<u32>,
    pub method: String,
    pub host: Option<String>,
    pub path: String,
    pub interval_s: u32,
    pub enabled: bool,
    pub last_run_at: Option<DateTime<Utc>>,
    pub last_ok_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

impl Upload {
    pub fn target(&self) -> String {
        match &self.host {
            Some(host) => format!("{host}:{}", self.path),
            None => self.path.clone(),
        }
    }

    fn due(&self, now: DateTime<Utc>) -> bool {
        // A failed nightly backup is worth retrying before tomorrow.
        let wait =
            if self.last_error.is_some() { self.interval_s.min(900) } else { self.interval_s };
        self.last_run_at.is_none_or(|t| (now - t).num_seconds() >= i64::from(wait))
    }
}

pub struct NewUpload<'a> {
    pub name: &'a str,
    /// None makes a database backup.
    pub template: Option<&'a str>,
    pub server_id: Option<u32>,
    pub method: &'a str,
    /// "host:/path" or "/path" on this computer.
    pub target: &'a str,
    pub interval_s: u32,
}

/// Splits "host:/path". Only plain characters are allowed, because the path
/// passes through sftp's command language and, for scp, the remote shell.
pub fn parse_target(target: &str) -> Result<(Option<&str>, &str)> {
    // C:\... and C:/... are local Windows paths, not hosts.
    let drive = target.as_bytes().get(1) == Some(&b':') && cfg!(windows);
    let Some((host, path)) = target.split_once(':').filter(|_| !drive) else {
        ensure!(Path::new(target).is_absolute(), "use host:/path, or a full path on this computer");
        return Ok((None, target));
    };
    let plain = |s: &str, extra: &str| {
        !s.is_empty()
            && !s.starts_with('-')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c) || extra.contains(c))
    };
    ensure!(plain(host, "@"), "bad host name; use user@host or an alias from ~/.ssh/config");
    ensure!(
        plain(path, "/"),
        "remote paths may only use letters, digits and / . _ - (paths without a leading / start \
         in the home folder)"
    );
    Ok((Some(host), path))
}

/// Parts of a path; both kinds of slash, because Windows takes either.
fn parts(path: &str) -> impl Iterator<Item = &str> {
    path.split(['/', '\\']).filter(|p| !p.is_empty())
}

fn extension(path: &str) -> String {
    let name = parts(path).last().unwrap_or("");
    name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
}

/// Pages can be set up over the web, but are written with this account's
/// rights. They may only become web files: never settings, keys or programs.
fn check_page_file(path: &str) -> Result<()> {
    ensure!(parts(path).all(|p| !p.starts_with('.')), "hidden files and folders are not allowed");
    ensure!(
        ["html", "htm", "json", "xml", "txt"].contains(&extension(path).as_str()),
        "the file name must end in .html, .htm, .json, .xml or .txt"
    );
    Ok(())
}

/// The same for the file a server reads banned addresses from.
pub fn check_ban_file(target: &str) -> Result<()> {
    let (_, path) = parse_target(target)?;
    let name = parts(path).last().unwrap_or("").to_ascii_lowercase();
    ensure!(parts(path).all(|p| !p.starts_with('.')), "hidden files and folders are not allowed");
    ensure!(
        ["ban", "deny", "block"].iter().any(|word| name.contains(word)) && extension(path) != "php",
        "the file name must contain ban, deny or block, such as banned_ips.txt"
    );
    Ok(())
}

/// Backups hold listener IPs and password hashes: never in a web folder.
fn check_backup_folder(path: &str) -> Result<()> {
    ensure!(
        parts(path).all(|p| !matches!(p, ".." | ".ssh" | ".gnupg")),
        "choose another folder for backups"
    );
    let web = parts(path).any(|part| {
        ["html", "htdocs", "public_html", "public", "webroot", "wwwroot"]
            .contains(&part.to_ascii_lowercase().as_str())
    });
    ensure!(!web, "refusing to put a database backup inside a web folder: {path}");
    Ok(())
}

pub async fn add(db: &MySqlPool, templates: &Templates, new: NewUpload<'_>) -> Result<()> {
    let (host, path) = parse_target(new.target)?;
    ensure!(!new.name.trim().is_empty(), "upload name is empty");
    ensure!(new.interval_s >= MIN_INTERVAL_S, "upload at most every {MIN_INTERVAL_S} seconds");
    match new.template {
        Some(template) => {
            templates.source(template)?;
            ensure!(!path.ends_with('/'), "give the full file name, such as {path}index.html");
            check_page_file(path)?;
        }
        None => {
            check_backup_folder(path)?;
            ensure!(
                backup::has_passphrase(db).await?,
                "set a backup passphrase in Settings first; backups are always encrypted"
            );
        }
    }
    let done = sqlx::query(
        "INSERT INTO uploads (name, kind, template, server_id, method, host, path, interval_s)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(new.name.trim())
    .bind(if new.template.is_some() { "page" } else { "backup" })
    .bind(new.template)
    .bind(new.server_id)
    .bind(new.method)
    .bind(host)
    .bind(path)
    .bind(new.interval_s)
    .execute(db)
    .await;
    match done {
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            bail!("an upload with that name already exists")
        }
        other => other.map(|_| ()).map_err(Into::into),
    }
}

pub async fn list(db: &MySqlPool) -> sqlx::Result<Vec<Upload>> {
    sqlx::query_as(
        "SELECT id, name, kind, template, server_id, method, host, path, interval_s, enabled,
                last_run_at, last_ok_at, last_error
         FROM uploads ORDER BY name",
    )
    .fetch_all(db)
    .await
}

pub async fn find(db: &MySqlPool, name: &str) -> Result<Upload> {
    let all = list(db).await?;
    all.into_iter().find(|u| u.name == name).with_context(|| format!("no upload called {name}"))
}

pub async fn set_enabled(db: &MySqlPool, id: u32, enabled: bool) -> sqlx::Result<()> {
    sqlx::query("UPDATE uploads SET enabled = ? WHERE id = ?")
        .bind(enabled)
        .bind(id)
        .execute(db)
        .await
        .map(|_| ())
}

/// Makes the running publisher send it at its next check.
pub async fn run_soon(db: &MySqlPool, id: u32) -> sqlx::Result<()> {
    sqlx::query("UPDATE uploads SET last_run_at = NULL WHERE id = ?")
        .bind(id)
        .execute(db)
        .await
        .map(|_| ())
}

/// Forgets the upload; files already sent stay where they are.
pub async fn remove(db: &MySqlPool, id: u32) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM uploads WHERE id = ?").bind(id).execute(db).await.map(|_| ())
}

#[derive(Clone)]
pub struct Publisher {
    pub db: MySqlPool,
    pub config: config::Config,
    pub vault: Vault,
    pub data_dir: PathBuf,
    pub updates: watch::Sender<u64>,
}

impl Publisher {
    pub fn templates(&self) -> Templates {
        Templates::new(&self.data_dir)
    }

    pub async fn run(&self, shutdown: impl Future<Output = ()>) -> Result<()> {
        self.clean_old_work();
        let work = async {
            loop {
                // First, so the collector has fresh numbers (and its lock) by then.
                tokio::time::sleep(CHECK).await;
                if let Err(e) = self.run_due().await {
                    warn!("cannot check uploads, will retry: {e:#}");
                }
            }
        };
        tokio::select! {
            () = work => {}
            () = shutdown => {}
        }
        Ok(())
    }

    async fn run_due(&self) -> Result<()> {
        // Stopped means the numbers are getting old, so leave pages alone.
        let collecting = db::collector_running(&self.db).await?;
        let now = Utc::now();
        let mut connected = false;
        for upload in list(&self.db).await? {
            let wanted =
                upload.enabled && upload.due(now) && (collecting || upload.kind == "backup");
            if !wanted {
                continue;
            }
            if upload.host.is_some() && std::mem::replace(&mut connected, true) {
                tokio::time::sleep(BETWEEN_CONNECTIONS).await;
            }
            let had_error = upload.last_error.is_some();
            match self.send(&upload).await {
                Ok(_) if had_error || upload.last_ok_at.is_none() => {
                    info!(upload = upload.name, "upload works: {}", upload.target());
                }
                Ok(_) => {}
                Err(e) if !had_error => warn!(upload = upload.name, "upload failed: {e:#}"),
                Err(_) => {}
            }
            self.updates.send_modify(|n| *n += 1);
        }
        Ok(())
    }

    /// Sends one upload now and records the result. Returns the size in bytes.
    pub async fn send(&self, upload: &Upload) -> Result<u64> {
        let result = match upload.kind.as_str() {
            "backup" => self.send_backup(upload).await,
            _ => self.send_page(upload).await,
        };
        let error =
            result.as_ref().err().map(|e| format!("{e:#}").chars().take(500).collect::<String>());
        sqlx::query(
            "UPDATE uploads SET last_run_at = UTC_TIMESTAMP(), last_error = ?,
               last_ok_at = IF(? IS NULL, UTC_TIMESTAMP(), last_ok_at) WHERE id = ?",
        )
        .bind(&error)
        .bind(&error)
        .bind(upload.id)
        .execute(&self.db)
        .await?;
        if error.is_some() != upload.last_error.is_some() {
            let (kind, message) = match &error {
                Some(e) => ("upload_failed", format!("{}: {e}", upload.name)),
                None => ("upload_works", format!("{} works again", upload.name)),
            };
            sqlx::query(
                "INSERT INTO events (ts, kind, message) VALUES (UTC_TIMESTAMP(3), ?, LEFT(?, 500))",
            )
            .bind(kind)
            .bind(message)
            .execute(&self.db)
            .await?;
        }
        result
    }

    pub async fn render(&self, template: &str, server: Option<u32>) -> Result<String> {
        self.templates().render(template, &Report::load(&self.db, server).await?)
    }

    async fn send_page(&self, upload: &Upload) -> Result<u64> {
        let template = upload.template.as_deref().context("upload has no template")?;
        // Checked when added, and again in case the database was edited.
        check_page_file(&upload.path)?;
        let text = self.render(template, upload.server_id).await?;
        let work = self.scratch()?;
        let file = work.0.join("page");
        std::fs::write(&file, &text)?;
        self.deliver(&upload.into(), &file, &upload.path, "664", PAGE_TIMEOUT).await?;
        Ok(text.len() as u64)
    }

    async fn send_backup(&self, upload: &Upload) -> Result<u64> {
        check_backup_folder(&upload.path)?;
        let work = self.scratch()?;
        let passphrase = backup::passphrase(&self.db, &self.vault).await?;
        let file = work.0.join("backup");
        let size = tokio::time::timeout(
            BACKUP_TIMEOUT,
            backup::dump(&self.config.database, &work.0, &file, passphrase),
        )
        .await
        .context("the backup took too long")??;
        // One file per weekday: a week of history that cleans up after itself.
        let day = chrono::Local::now().format("%a").to_string().to_lowercase();
        let name = format!("{}-{day}.sql.gz.age", self.config.database.name);
        let path = format!("{}/{name}", upload.path.trim_end_matches('/'));
        self.deliver(&upload.into(), &file, &path, "600", BACKUP_TIMEOUT).await?;
        Ok(size)
    }

    /// Reads a small text file from "host:/path" or "/path"; None if missing.
    pub async fn fetch_text(&self, target: &str) -> Result<Option<String>> {
        let (host, path) = parse_target(target)?;
        let Some(host) = host else {
            return match std::fs::read_to_string(path) {
                Ok(text) => Ok(Some(text)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e).with_context(|| format!("cannot read {path}")),
            };
        };
        let work = self.scratch()?;
        let file = work.0.join("fetched");
        let local = file.to_str().context("the data folder has an unusual name")?;
        let batch = format!("get {path} \"{local}\"\n");
        match self.ssh_tool("sftp", &["-b", "-", "--", host], &batch, PAGE_TIMEOUT).await {
            Ok(()) => Ok(Some(std::fs::read_to_string(&file)?)),
            // Any other problem must not look like an empty file.
            Err(e)
                if {
                    let e = format!("{e:#}");
                    e.contains("File \"") && e.contains("not found")
                } =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Writes a ban file.
    pub async fn send_text(&self, target: &str, text: &str) -> Result<()> {
        check_ban_file(target)?;
        let (host, path) = parse_target(target)?;
        let work = self.scratch()?;
        let file = work.0.join("text");
        std::fs::write(&file, text)?;
        let to = Destination { host, scp: false, make_folder: false };
        self.deliver(&to, &file, path, "664", PAGE_TIMEOUT).await
    }

    /// Removes working folders left behind by a crash; they may hold a backup.
    fn clean_old_work(&self) {
        for entry in std::fs::read_dir(&self.data_dir).into_iter().flatten().flatten() {
            let old = entry
                .metadata()
                .and_then(|m| m.modified())
                .is_ok_and(|t| t.elapsed().is_ok_and(|age| age > 2 * BACKUP_TIMEOUT));
            if old && entry.file_name().to_string_lossy().starts_with("work-") {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }

    /// Private working folder, deleted when dropped.
    fn scratch(&self) -> Result<Scratch> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = self.data_dir.join(format!("work-{}-{number}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let scratch = Scratch(dir);
        #[cfg(unix)]
        std::fs::set_permissions(&scratch.0, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        Ok(scratch)
    }

    /// Writes to a temporary name, then renames, so visitors never see half a file.
    async fn deliver(
        &self,
        to: &Destination<'_>,
        file: &Path,
        path: &str,
        mode: &str,
        limit: Duration,
    ) -> Result<()> {
        let (folder, name) = path
            .rsplit_once('/')
            .map_or((".", path), |(f, n)| (if f.is_empty() { "/" } else { f }, n));
        let partial = format!("{}/.{name}.part", folder.trim_end_matches('/'));
        let Some(host) = to.host else {
            return deliver_locally(file, Path::new(path), mode, to.make_folder);
        };
        // Checked when added, and again in case the database was edited.
        parse_target(&format!("{host}:{path}"))?;
        let local = file.to_str().context("the data folder has an unusual name")?;
        ensure!(!local.contains(['"', '\\', '\n']), "the data folder has an unusual name");
        // Sent with the final rights from the start: a backup must not be
        // readable by others even for the moment until chmod runs.
        set_mode(file, mode)?;
        if to.scp {
            self.ssh_tool("scp", &["-p", "--", local, &format!("{host}:{partial}")], "", limit)
                .await?;
            let command = format!("chmod {mode} {partial} && mv -f {partial} {path}");
            self.ssh_tool("ssh", &["--", host, &command], "", limit).await
        } else {
            // "-" in front means: carry on if this fails (the folder exists).
            let mkdir = if to.make_folder { format!("-mkdir {folder}\n") } else { String::new() };
            let batch = format!(
                "{mkdir}put -p \"{local}\" {partial}\nchmod {mode} {partial}\nrename {partial} {path}\n"
            );
            self.ssh_tool("sftp", &["-b", "-", "--", host], &batch, limit).await
        }
    }

    async fn ssh_tool(
        &self,
        tool: &str,
        args: &[&str],
        input: &str,
        limit: Duration,
    ) -> Result<()> {
        let mut command = Command::new(tool);
        if let Some(file) = &self.config.ssh_config {
            command.arg("-F").arg(file);
        }
        // Never wait for a person to type something.
        command.args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=15"]).args(args);
        command.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped());
        command.kill_on_drop(true);
        let mut child = command.spawn().with_context(|| format!("cannot start {tool}"))?;
        let mut stdin = child.stdin.take().context("no stdin")?;
        // Fails if the tool already quit; its own message below says why.
        let _ = stdin.write_all(input.as_bytes()).await;
        drop(stdin);
        let out = tokio::time::timeout(limit, child.wait_with_output())
            .await
            .with_context(|| format!("{tool} took too long"))??;
        if !out.status.success() {
            let message = String::from_utf8_lossy(&out.stderr);
            let message: Vec<&str> =
                message.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
            bail!("{tool} failed: {}", message.join("; "));
        }
        Ok(())
    }
}

struct Destination<'a> {
    host: Option<&'a str>,
    scp: bool,
    make_folder: bool,
}

impl<'a> From<&'a Upload> for Destination<'a> {
    fn from(u: &'a Upload) -> Self {
        Self { host: u.host.as_deref(), scp: u.method == "scp", make_folder: u.kind == "backup" }
    }
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn set_mode(file: &Path, mode: &str) -> Result<()> {
    #[cfg(unix)]
    {
        let mode = u32::from_str_radix(mode, 8)?;
        let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
        std::fs::set_permissions(file, mode)?;
    }
    #[cfg(not(unix))]
    let _ = (file, mode);
    Ok(())
}

fn deliver_locally(file: &Path, target: &Path, mode: &str, make_folder: bool) -> Result<()> {
    let folder = target.parent().context("no folder in path")?;
    if make_folder {
        std::fs::create_dir_all(folder)?;
    }
    let name = target.file_name().context("no file name in path")?.to_string_lossy();
    let partial = folder.join(format!(".{name}.part"));
    let failed = |e| anyhow::anyhow!("cannot write {}: {e}", target.display());
    // Private until complete, and a new file: never through a link that
    // someone else may have put there.
    let _ = std::fs::remove_file(&partial);
    crate::config::write_private_new(&partial, b"")?;
    let mut from = std::fs::File::open(file)?;
    let mut to = std::fs::OpenOptions::new().write(true).open(&partial).map_err(failed)?;
    std::io::copy(&mut from, &mut to).map_err(failed)?;
    set_mode(&partial, mode)?;
    std::fs::rename(&partial, target).map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        assert_eq!(
            parse_target("web1:/var/www/a.html").unwrap(),
            (Some("web1"), "/var/www/a.html")
        );
        assert_eq!(parse_target("me@h:b/a.html").unwrap(), (Some("me@h"), "b/a.html"));
        assert_eq!(parse_target("/tmp/my file.html").unwrap(), (None, "/tmp/my file.html"));
        for bad in [
            "a.html",
            "h:",
            ":/a",
            "-oProxyCommand=x:/a",
            "h:/a;rm -rf x",
            "h:/a b",
            "h:~/a",
            "h:/a\nrm b",
            "h:-r",
            "h:/$(x)",
            "h x:/a",
        ] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_harmless_files_can_be_written() {
        for good in ["/var/www/x/html/stats.html", "site/stats.JSON", "/a/stats.inc.html"] {
            assert!(check_page_file(good).is_ok(), "{good}");
        }
        for bad in [
            "/Users/me/.zshrc",
            "/Users/me/.ssh/authorized_keys",
            "/Users/me/.ssh/x.html",
            "/var/www/html/shell.php",
            "/x/Library/LaunchAgents/a.plist",
            "/etc/crontab",
            "/a/../.profile",
            "C:\\x\\.ssh\\a.txt",
            "/a/x.html.sh",
            "/a/.htaccess",
        ] {
            assert!(check_page_file(bad).is_err(), "{bad}");
        }
        for good in ["h:/etc/mcaster1/banned_ips.txt", "/opt/dnas/deny-ip", "h:block.list"] {
            assert!(check_ban_file(good).is_ok(), "{good}");
        }
        for bad in ["/me/.ssh/authorized_keys", "/etc/passwd", "h:.ssh/banned", "/www/ban.php"] {
            assert!(check_ban_file(bad).is_err(), "{bad}");
        }
        assert!(check_backup_folder("/me/.ssh").is_err());
    }

    #[test]
    fn backups_stay_out_of_web_folders() {
        for bad in ["/var/www/x.com/html", "/var/www/x.com/html/b", "public_html/b", "/x/HTDOCS"] {
            assert!(check_backup_folder(bad).is_err(), "{bad}");
        }
        assert!(check_backup_folder("/var/www/x.com/.backups").is_ok());
    }
}
