//! Dumps the whole database with MariaDB's own tool, compressed.

use crate::config::{Database, write_private_new};
use anyhow::{Context, Result, bail, ensure};
use flate2::{Compression, write::GzEncoder};
use std::io::Write;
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

/// `work` must be a private folder. Returns the compressed size.
pub async fn dump(config: &Database, work: &Path, target: &Path) -> Result<u64> {
    // In a file, because command lines are visible to every user.
    let quote = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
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
    let mut gzip = GzEncoder::new(file, Compression::default());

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
        gzip.finish()?;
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
