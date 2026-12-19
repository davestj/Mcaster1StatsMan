//! Encrypts server admin passwords before they go into the database.
//! The key lives in a private file next to the config, so a copy of the
//! database alone does not reveal them.

use crate::config::write_private_new;
use anyhow::{Context, Result, anyhow};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::path::Path;

const NONCE_LEN: usize = 12;

#[derive(Clone)]
pub struct Vault {
    cipher: ChaCha20Poly1305,
    /// Derived one-way from the key, for values that are shown.
    public_key: Vec<u8>,
}

fn hmac(key: &[u8], text: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any length works");
    mac.update(text.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

impl Vault {
    /// Loads the key file, creating it on first use.
    pub fn open(path: &Path) -> Result<Self> {
        if !path.exists() {
            let mut key = [0u8; 32];
            getrandom::fill(&mut key).map_err(|e| anyhow!("no system randomness: {e}"))?;
            write_private_new(path, &key)?;
        }
        let key = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
        Self::from_key(&key).with_context(|| format!("{} is not a valid key", path.display()))
    }

    fn from_key(key: &[u8]) -> Result<Self> {
        let cipher =
            ChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("key must be 32 bytes"))?;
        Ok(Self { cipher, public_key: hmac(key, "statsman shown values") })
    }

    /// `context` is the server URL: changing a server's URL in the database
    /// makes its password undecryptable rather than sending it elsewhere.
    pub fn encrypt(&self, secret: &str, context: &str) -> Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|e| anyhow!("no system randomness: {e}"))?;
        let payload = Payload { msg: secret.as_bytes(), aad: context.as_bytes() };
        let sealed = self
            .cipher
            .encrypt(&nonce.into(), payload)
            .map_err(|_| anyhow!("encryption failed"))?;
        Ok([&nonce[..], &sealed].concat())
    }

    /// A fixed value for a text that nobody else can work out. It may be shown
    /// to anyone, so it must not come from the encryption key itself.
    pub fn fingerprint(&self, text: &str) -> Vec<u8> {
        hmac(&self.public_key, text)
    }

    pub fn decrypt(&self, data: &[u8], context: &str) -> Result<String> {
        let (nonce, sealed) =
            data.split_first_chunk::<NONCE_LEN>().context("stored password is damaged")?;
        let payload = Payload { msg: sealed, aad: context.as_bytes() };
        let plain = self.cipher.decrypt(&(*nonce).into(), payload).map_err(|_| {
            anyhow!(
                "cannot decrypt the admin password (key file or server URL changed); set it again"
            )
        })?;
        Ok(String::from_utf8(plain)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_is_bound_to_url_and_key() {
        let vault = Vault::from_key(&[7; 32]).unwrap();
        let sealed = vault.encrypt("s3cret", "https://a").unwrap();
        assert!(!sealed.windows(6).any(|w| w == b"s3cret"));
        assert_ne!(sealed, vault.encrypt("s3cret", "https://a").unwrap());
        assert_eq!(vault.decrypt(&sealed, "https://a").unwrap(), "s3cret");
        assert!(vault.decrypt(&sealed, "https://evil").is_err());
        assert!(Vault::from_key(&[8; 32]).unwrap().decrypt(&sealed, "https://a").is_err());
        assert!(vault.decrypt(b"short", "https://a").is_err());
    }
}
