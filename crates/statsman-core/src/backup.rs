//! Dumps the whole database with MariaDB's own tool, compressed and encrypted.
//!
//! The files use the age format (https://age-encryption.org), so they can be
//! opened with `statsmand backup open` or with the `age` tool, without StatsMan.

use crate::config::{Database, write_private_new};
use crate::crypto::Vault;
use crate::db;
use age::secrecy::SecretString;
use anyhow::{Context, Result, bail, ensure};
use data_encoding::HEXLOWER;
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use sqlx::MySqlPool;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// Background services get a short PATH, so look in the usual places too.
fn find_tool() -> Result<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let folders: Vec<PathBuf> = std::env::split_paths(&path)
        .chain(["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"].map(PathBuf::from))
        .collect();
    for name in ["mariadb-dump", "mysqldump"] {
        for folder in &folders {
            let tool = folder.join(name).with_extension(std::env::consts::EXE_EXTENSION);
            if tool.is_file() {
                return Ok(tool);
            }
        }
    }
    bail!("mariadb-dump was not found; install the MariaDB client tools")
}

pub const MIN_PASSPHRASE: usize = 12;
const SETTING: &str = "backup_passphrase";
const CONTEXT: &str = "backup passphrase";

/// Stored encrypted with the key file, which is not part of any backup.
pub async fn set_passphrase(db: &MySqlPool, vault: &Vault, passphrase: &str) -> Result<()> {
    ensure!(
        passphrase.chars().count() >= MIN_PASSPHRASE && passphrase.len() <= 90,
        "use a backup passphrase of {MIN_PASSPHRASE} to 90 characters"
    );
    ensure!(passphrase.trim() == passphrase, "the passphrase must not start or end with a space");
    let sealed = HEXLOWER.encode(&vault.encrypt(passphrase, CONTEXT)?);
    Ok(db::set_text_setting(db, SETTING, &sealed).await?)
}

pub async fn has_passphrase(db: &MySqlPool) -> sqlx::Result<bool> {
    Ok(db::text_setting(db, SETTING).await?.is_some())
}

pub async fn passphrase(db: &MySqlPool, vault: &Vault) -> Result<SecretString> {
    let sealed = db::text_setting(db, SETTING)
        .await?
        .context("set a backup passphrase in Settings first; backups are always encrypted")?;
    let sealed = HEXLOWER.decode(sealed.as_bytes()).context("stored passphrase is damaged")?;
    Ok(vault.decrypt(&sealed, CONTEXT).context("set the backup passphrase again")?.into())
}

/// Turns a backup file back into SQL.
pub fn open(backup: impl Read, passphrase: &str, mut sql: impl Write) -> Result<()> {
    let backup = age::Decryptor::new(backup).context("this is not an encrypted backup")?;
    let identity = age::scrypt::Identity::new(passphrase.to_string().into());
    let compressed = backup
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|e| anyhow::anyhow!("cannot open the backup: {e}"))?;
    std::io::copy(&mut GzDecoder::new(compressed), &mut sql)
        .context("the backup is damaged or incomplete")?;
    Ok(())
}

/// `work` must be a private folder. Returns the compressed size.
pub async fn dump(
    config: &Database,
    work: &Path,
    target: &Path,
    passphrase: SecretString,
) -> Result<u64> {
    // In a file, because command lines are visible to every user.
    let quote = |s: &str| {
        let s = s.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{}\"", s.replace('\n', "\\n").replace('\r', "\\r"))
    };
    let mut login =
        format!("[client]\nuser={}\npassword={}\n", quote(&config.user), quote(&config.password));
    match &config.socket {
        Some(path) => login += &format!("socket={}\n", quote(&path.to_string_lossy())),
        None => login += &format!("host={}\nport={}\n", quote(&config.host), config.port),
    }
    let login_file = work.join("login.cnf");
    write_private_new(&login_file, login.as_bytes())?;

    let mut child = Command::new(find_tool()?)
        .arg(format!("--defaults-file={}", login_file.display()))
        .args(["--single-transaction", "--quick", "--skip-lock-tables"])
        .arg(format!("--ignore-table-data={}.web_sessions", config.name))
        .arg(&config.name)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdout = child.stdout.take().context("no output")?;
    let mut stderr = child.stderr.take().context("no output")?;
    write_private_new(target, b"")?;
    let file = std::fs::OpenOptions::new().write(true).open(target)?;
    // Turning the passphrase into a key is slow on purpose.
    let encrypted = tokio::task::spawn_blocking(move || {
        age::Encryptor::with_user_passphrase(passphrase).wrap_output(file)
    })
    .await??;
    let mut gzip = GzEncoder::new(encrypted, Compression::default());

    let mut errors = String::new();
    let copy = async {
        let mut buffer = vec![0; 128 * 1024];
        let mut tail = Vec::new();
        loop {
            let n = stdout.read(&mut buffer).await?;
            if n == 0 {
                break;
            }
            gzip.write_all(&buffer[..n])?;
            tail.extend_from_slice(&buffer[..n]);
            let extra = tail.len().saturating_sub(200);
            tail.drain(..extra);
        }
        // Both must be completed, or the file cannot be opened.
        gzip.finish()?.finish()?;
        anyhow::Ok(tail)
    };
    // On a write error (disk full) this returns at once and the tool is killed.
    let read_errors = async { anyhow::Ok(stderr.read_to_string(&mut errors).await?) };
    let (tail, _) = tokio::try_join!(copy, read_errors).context("cannot write the backup")?;
    let status = child.wait().await?;
    ensure!(status.success(), "mariadb-dump failed: {}", errors.trim());
    ensure!(String::from_utf8_lossy(&tail).contains("Dump completed"), "the backup is incomplete");
    Ok(std::fs::metadata(target)?.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_only_whole_files_with_the_right_passphrase() {
        let mut encryptor = age::scrypt::Recipient::new("a long passphrase".to_string().into());
        encryptor.set_work_factor(8); // fast, for this test only
        let recipient = std::iter::once(&encryptor as &dyn age::Recipient);
        let mut file = Vec::new();
        let out = age::Encryptor::with_recipients(recipient).unwrap().wrap_output(&mut file);
        let mut gzip = GzEncoder::new(out.unwrap(), Compression::default());
        gzip.write_all(b"SELECT 1;").unwrap();
        gzip.finish().unwrap().finish().unwrap();

        let mut sql = Vec::new();
        open(&file[..], "a long passphrase", &mut sql).unwrap();
        assert_eq!(sql, b"SELECT 1;");
        assert!(!file.windows(6).any(|w| w == b"SELECT"));
        assert!(open(&file[..], "another passphrase", Vec::new()).is_err());
        assert!(open(&file[..file.len() - 5], "a long passphrase", Vec::new()).is_err());
        let mut changed = file.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(open(&changed[..], "a long passphrase", Vec::new()).is_err());
        assert!(open(&b"plain"[..], "a long passphrase", Vec::new()).is_err());
    }
}
