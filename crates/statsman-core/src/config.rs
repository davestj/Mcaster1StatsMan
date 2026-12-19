//! Local settings file (TOML). It says how to reach the database and where
//! the web interface listens; everything else lives in the database itself.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub database: Database,
    pub web: Web,
    /// Use this ssh config for uploads instead of ~/.ssh/config.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_config: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Web {
    /// Changed by Start and Stop; StatsMan follows changes to this section
    /// while it runs.
    pub enabled: bool,
    /// 127.0.0.1 is this computer only; 0.0.0.0 allows remote access.
    pub listen: SocketAddr,
    /// Extra host names for the automatic self-signed certificate.
    pub names: Vec<String>,
    /// Your own certificate (PEM, full chain) and its key. Set both or neither.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<PathBuf>,
}

impl Default for Web {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: SocketAddr::from(([127, 0, 0, 1], 8943)),
            names: Vec::new(),
            cert: None,
            key: None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Database {
    pub host: String,
    pub port: u16,
    /// Unix socket path. When set it is used instead of host and port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket: Option<PathBuf>,
    pub user: String,
    pub password: String,
    pub name: String,
}

impl Default for Database {
    fn default() -> Self {
        Self {
            host: "localhost".into(),
            port: 3306,
            socket: None,
            user: "root".into(),
            password: String::new(),
            name: "mcaster1_statsman".into(),
        }
    }
}

// Written by hand so the password can never end up in a log.
impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@{}:{}/{}", self.user, self.host, self.port, self.name)
    }
}

impl Config {
    pub fn default_path() -> Result<PathBuf> {
        let dirs = directories::ProjectDirs::from("com", "Mcaster1", "StatsMan")
            .context("cannot find your home directory")?;
        Ok(dirs.config_dir().join("statsman.toml"))
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| {
            format!("cannot read {} (run `statsmand init` first)", path.display())
        })?;
        let config: Self =
            toml::from_str(&text).with_context(|| format!("bad config in {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        let name = &self.database.name;
        ensure!(
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
            "database name may only contain letters, digits and _"
        );
        ensure!(
            self.web.cert.is_some() == self.web.key.is_some(),
            "set both the certificate and its key, or neither"
        );
        for name in &self.web.names {
            let part = |p: &str| {
                (1..=63).contains(&p.len())
                    && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && !p.starts_with('-')
                    && !p.ends_with('-')
            };
            ensure!(
                name.parse::<std::net::IpAddr>().is_ok()
                    || (name.len() <= 253 && name.split('.').all(part)),
                "{name:?} is not a host name or IP address"
            );
        }
        Ok(())
    }

    /// Replaces the file in one step, so a crash can't leave half of it.
    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let new = path.with_extension("toml.new");
        let _ = std::fs::remove_file(&new);
        self.create(&new)?;
        std::fs::rename(&new, path).with_context(|| format!("cannot write {}", path.display()))
    }

    /// Writes a new file readable only by the current user. Never overwrites.
    pub fn create(&self, path: &Path) -> Result<()> {
        write_private_new(path, self.to_text()?.as_bytes())
    }

    pub fn to_text(&self) -> Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }
}

/// Creates a file only its owner can read; fails if it already exists.
pub fn write_private_new(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent()
        && !dir.exists()
    {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file =
        options.open(path).with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(data)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_fill_missing_fields_and_typos_are_rejected() {
        let config: Config = toml::from_str("[database]\nuser = \"statsman\"").unwrap();
        assert_eq!(config.database.user, "statsman");
        assert_eq!(config.database.port, 3306);
        assert!(toml::from_str::<Config>("[database]\nusr = \"x\"").is_err());
    }

    #[test]
    fn debug_output_hides_password() {
        let db = Database { password: "hunter2".into(), ..Default::default() };
        assert!(!format!("{db:?}").contains("hunter2"));
    }
}
