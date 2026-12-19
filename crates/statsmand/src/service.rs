//! Background service: a LaunchAgent on macOS, a systemd user unit on Linux.

use anyhow::{Context, Result, bail, ensure};
use std::path::{Path, PathBuf};
use std::process::Command as Process;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Start now and at every login
    Install,
    /// Stop and remove the service; settings and data stay
    Uninstall,
}

const LABEL: &str = "com.mcaster1.statsmand";

pub fn handle(command: &Command, config: &Path) -> Result<()> {
    if cfg!(not(any(target_os = "macos", target_os = "linux"))) {
        bail!("installing as a service is not supported on this system yet; use `statsmand run`");
    }
    let dirs = directories::BaseDirs::new().context("cannot find your home directory")?;
    let home = dirs.home_dir();
    match command {
        Command::Install => {
            let config = std::path::absolute(config)?;
            ensure!(config.exists(), "run `statsmand init` first");
            let exe = std::env::current_exe()?.canonicalize()?;
            if exe.components().any(|c| c.as_os_str() == "target") {
                eprintln!("warning: this runs from a build folder; `cargo clean` would break it");
            }
            install(home, &exe, &config)
        }
        Command::Uninstall => uninstall(home),
    }
}

fn run(program: &str, args: &[&str]) -> Result<()> {
    let out = Process::new(program).args(args).output()?;
    let error = String::from_utf8_lossy(&out.stderr);
    ensure!(out.status.success(), "{program} {} failed: {}", args.join(" "), error.trim());
    Ok(())
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn plist(exe: &Path, config: &Path, log: &Path) -> String {
    let xml = |p: &Path| {
        p.to_string_lossy().replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array><string>{}</string><string>--config</string><string>{}</string><string>run</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>15</integer>
  <key>StandardErrorPath</key><string>{}</string>
</dict>
</plist>
"#,
        xml(exe),
        xml(config),
        xml(log)
    )
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn unit(exe: &Path, config: &Path) -> String {
    let quote = |p: &Path| {
        let p = p.to_string_lossy();
        format!("\"{}\"", p.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%"))
    };
    format!(
        "[Unit]\nDescription=Mcaster1StatsMan stats collector\n\n\
         [Service]\nExecStart={} --config {} run\nRestart=always\nRestartSec=15\n\n\
         [Install]\nWantedBy=default.target\n",
        quote(exe),
        quote(config)
    )
}

#[cfg(target_os = "macos")]
fn plist_path(home: &Path) -> PathBuf {
    home.join("Library/LaunchAgents").join(format!("{LABEL}.plist"))
}

#[cfg(target_os = "macos")]
fn domain() -> Result<String> {
    let out = Process::new("id").arg("-u").output()?;
    Ok(format!("gui/{}", String::from_utf8(out.stdout)?.trim()))
}

#[cfg(target_os = "macos")]
fn install(home: &Path, exe: &Path, config: &Path) -> Result<()> {
    let (file, log) = (plist_path(home), home.join("Library/Logs/Mcaster1StatsMan.log"));
    ensure!(!file.exists(), "already installed; run `statsmand service uninstall` first");
    std::fs::create_dir_all(file.parent().context("no folder")?)?;
    std::fs::write(&file, plist(exe, config, &log))?;
    if let Err(e) = run("launchctl", &["bootstrap", &domain()?, &file.to_string_lossy()]) {
        let _ = std::fs::remove_file(&file);
        return Err(e);
    }
    println!("service started; log: {}", log.display());
    Ok(())
}

#[cfg(target_os = "macos")]
fn uninstall(home: &Path) -> Result<()> {
    let file = plist_path(home);
    ensure!(file.exists(), "the service is not installed");
    let stopped = run("launchctl", &["bootout", &format!("{}/{LABEL}", domain()?)]);
    std::fs::remove_file(&file)?;
    if let Err(e) = stopped {
        eprintln!("note: {e}");
    }
    println!("service removed");
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn unit_path(home: &Path) -> PathBuf {
    home.join(".config/systemd/user/statsmand.service")
}

#[cfg(not(target_os = "macos"))]
fn install(home: &Path, exe: &Path, config: &Path) -> Result<()> {
    let file = unit_path(home);
    ensure!(!file.exists(), "already installed; run `statsmand service uninstall` first");
    std::fs::create_dir_all(file.parent().context("no folder")?)?;
    std::fs::write(&file, unit(exe, config))?;
    run("systemctl", &["--user", "daemon-reload"])?;
    run("systemctl", &["--user", "enable", "--now", "statsmand"])?;
    println!("service started; log: journalctl --user -u statsmand");
    println!("to keep it running while logged out: loginctl enable-linger");
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn uninstall(home: &Path) -> Result<()> {
    let file = unit_path(home);
    ensure!(file.exists(), "the service is not installed");
    run("systemctl", &["--user", "disable", "--now", "statsmand"])?;
    std::fs::remove_file(&file)?;
    run("systemctl", &["--user", "daemon-reload"])?;
    println!("service removed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_escaped() {
        let p = plist(Path::new("/a & b/x"), Path::new("/c"), Path::new("/l"));
        assert!(p.contains("<string>/a &amp; b/x</string>"));
        let u = unit(Path::new("/a b/100%"), Path::new("/c"));
        assert!(u.contains("ExecStart=\"/a b/100%%\" --config \"/c\" run"));
    }
}
