//! Codes from authenticator apps (RFC 6238, the variant every app supports).

use anyhow::{Result, anyhow};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use qrcode::QrCode;
use qrcode::render::svg;
use sha1::Sha1;

const STEP_S: i64 = 30;

pub fn new_secret() -> Result<String> {
    let mut secret = [0u8; 20];
    getrandom::fill(&mut secret).map_err(|e| anyhow!("no system randomness: {e}"))?;
    Ok(BASE32_NOPAD.encode(&secret))
}

fn code(secret: &[u8], step: i64) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("any length works");
    mac.update(&step.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let at = usize::from(hash[19] & 15);
    let number = u32::from_be_bytes([hash[at], hash[at + 1], hash[at + 2], hash[at + 3]]);
    (number & 0x7fff_ffff) % 1_000_000
}

/// Returns the time step the code belongs to. Allows one step of clock
/// difference, and nothing at or before `used`, so a code works only once.
pub fn verify(secret: &str, input: &str, used: Option<i64>, now: i64) -> Option<i64> {
    let secret = BASE32_NOPAD.decode(secret.as_bytes()).ok()?;
    let digits: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.len() != 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let number: u32 = digits.parse().ok()?;
    let step = now / STEP_S;
    (step - 1..=step + 1)
        .find(|s| code(&secret, *s) == number)
        .filter(|s| used.is_none_or(|used| *s > used))
}

/// The QR code to scan, as an SVG picture.
pub fn qr(secret: &str, username: &str) -> Result<String> {
    let mut url = url::Url::parse("otpauth://totp/")?;
    url.set_path(&format!("Mcaster1StatsMan:{username}"));
    url.query_pairs_mut().append_pair("secret", secret).append_pair("issuer", "Mcaster1StatsMan");
    Ok(QrCode::new(url.as_str())?.render::<svg::Color>().min_dimensions(220, 220).build())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_6238_examples() {
        let key = b"12345678901234567890";
        for (time, expected) in
            [(59, 287082), (1111111109, 81804), (1234567890, 5924), (20000000000, 353130)]
        {
            assert_eq!(code(key, time / STEP_S), expected);
        }
        let secret = BASE32_NOPAD.encode(key);
        assert_eq!(verify(&secret, "287 082", None, 59), Some(1));
        assert_eq!(verify(&secret, "287082", None, 89), Some(1), "one step late");
        assert_eq!(verify(&secret, "287082", None, 150), None, "too late");
        assert_eq!(verify(&secret, "287082", Some(1), 59), None, "already used");
        assert_eq!(verify(&secret, "28708", None, 59), None);
    }

    #[test]
    fn qr_is_a_picture() {
        let secret = new_secret().unwrap();
        assert_eq!(secret.len(), 32);
        assert!(qr(&secret, "dave").unwrap().contains("<svg"));
    }
}
