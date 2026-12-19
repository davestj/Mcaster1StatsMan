//! Certificates: your own PEM files, or an automatic self-signed one.

use anyhow::{Context, Result};
use axum_server::tls_rustls::RustlsConfig;
use statsman_core::config::{Web, write_private_new};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{info, warn};

const DAY: Duration = Duration::from_secs(86400);
/// macOS rejects certificates valid for more than 825 days.
const VALID_DAYS: i64 = 820;
const RENEW_AFTER: Duration = Duration::from_secs(400 * 86400);

/// Checks that these files can be used together.
pub async fn check(cert: &Path, key: &Path) -> Result<()> {
    RustlsConfig::from_pem_file(cert, key)
        .await
        .with_context(|| format!("cannot use certificate {}", cert.display()))?;
    Ok(())
}

pub async fn load(config: &Web, data_dir: &Path) -> Result<RustlsConfig> {
    let (cert, key) = match (&config.cert, &config.key) {
        (Some(cert), Some(key)) => (cert.clone(), key.clone()),
        _ => self_signed(config, data_dir)?,
    };
    let tls = RustlsConfig::from_pem_file(&cert, &key)
        .await
        .with_context(|| format!("cannot use certificate {}", cert.display()))?;
    // Pick up renewed files, such as from Let's Encrypt, without a restart.
    let reload = tls.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(DAY / 4).await;
            if let Err(e) = reload.reload_from_pem_file(&cert, &key).await {
                warn!("cannot reload certificate {}: {e}", cert.display());
            }
        }
    });
    Ok(tls)
}

fn self_signed(config: &Web, dir: &Path) -> Result<(PathBuf, PathBuf)> {
    let (cert, key) = (dir.join("web-cert.pem"), dir.join("web-key.pem"));
    let age = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok()?.elapsed().ok();
    if key.exists() && age(&cert).is_some_and(|age| age < RENEW_AFTER) {
        return Ok((cert, key));
    }
    for old in [&cert, &key] {
        if old.exists() {
            std::fs::remove_file(old)?;
        }
    }
    let mut names = vec!["localhost".to_string(), "127.0.0.1".into(), "::1".into()];
    names.extend(config.names.iter().cloned());
    let mut params = rcgen::CertificateParams::new(names)?;
    params.distinguished_name.push(rcgen::DnType::CommonName, "Mcaster1StatsMan");
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let now = std::time::SystemTime::now();
    params.not_before = (now - DAY).into();
    params.not_after = (now + DAY * VALID_DAYS as u32).into();
    let pair = rcgen::KeyPair::generate()?;
    let signed = params.self_signed(&pair)?;
    write_private_new(&key, pair.serialize_pem().as_bytes())?;
    write_private_new(&cert, signed.pem().as_bytes())?;
    info!("created self-signed certificate {}", cert.display());
    Ok((cert, key))
}
