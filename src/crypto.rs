//! Hashing, random tokens and HMAC signatures keyed by the application key.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

type HmacSha256 = Hmac<Sha256>;

/// The lowercase hex SHA-256 of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Lowercase hex of `bytes`.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// `bytes` random bytes from the operating system, base64url without padding.
#[must_use]
pub fn random_token(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    rand::fill(buffer.as_mut_slice());
    URL_SAFE_NO_PAD.encode(buffer)
}

/// A short id people can read out and search for: `len` characters from an alphabet without
/// look-alikes or punctuation.
#[must_use]
pub fn reference_id(len: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    (0..len)
        .map(|_| char::from(ALPHABET[rand::random_range(0..ALPHABET.len())]))
        .collect()
}

/// base64url without padding.
#[must_use]
pub fn b64(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decode base64url without padding.
#[must_use]
pub fn unb64(data: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(data).ok()
}

/// HMAC-SHA256 of `message` under `key`, separated by `purpose` so a signature made for one
/// purpose never verifies for another.
#[must_use]
pub fn hmac_with(key: &[u8], purpose: &str, message: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(b"laravel-rust-mcp-guard:");
    mac.update(purpose.as_bytes());
    mac.update(b"\0");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

/// Whether two byte strings are equal, in constant time.
#[must_use]
pub fn constant_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && bool::from(left.ct_eq(right))
}

/// The application key's bytes, from `APP_KEY`.
///
/// # Errors
///
/// Fails when `APP_KEY` is missing or invalid.
pub fn app_key() -> laravel::Result<Vec<u8>> {
    let config = laravel::config();
    let encrypter = laravel::crypt::Encrypter::from_config(&config.app).map_err(|error| {
        laravel::Error::msg(format!("laravel-rust-mcp-guard needs APP_KEY: {error}"))
    })?;
    Ok(encrypter.key().to_vec())
}

/// Sign `message` for `purpose` with the application key; base64url.
///
/// # Errors
///
/// Fails when `APP_KEY` is missing.
pub fn sign(purpose: &str, message: &[u8]) -> laravel::Result<String> {
    Ok(b64(&hmac_with(&app_key()?, purpose, message)))
}

/// Check a signature made by [`sign`].
///
/// # Errors
///
/// Fails when `APP_KEY` is missing.
pub fn verify(purpose: &str, message: &[u8], signature: &str) -> laravel::Result<bool> {
    let Some(given) = unb64(signature) else {
        return Ok(false);
    };
    Ok(constant_eq(
        &hmac_with(&app_key()?, purpose, message),
        &given,
    ))
}

/// Seal `payload` as `base64url(json).signature`, for values a client carries back.
///
/// # Errors
///
/// Fails when `APP_KEY` is missing.
pub fn seal(purpose: &str, payload: &serde_json::Value) -> laravel::Result<String> {
    let body = b64(payload.to_string().as_bytes());
    let signature = sign(purpose, body.as_bytes())?;
    Ok(format!("{body}.{signature}"))
}

/// Open a value sealed by [`seal`]; `None` when it was tampered with or isn't one.
///
/// # Errors
///
/// Fails when `APP_KEY` is missing.
pub fn unseal(purpose: &str, sealed: &str) -> laravel::Result<Option<serde_json::Value>> {
    let Some((body, signature)) = sealed.split_once('.') else {
        return Ok(None);
    };
    if !verify(purpose, body.as_bytes(), signature)? {
        return Ok(None);
    }
    Ok(unb64(body).and_then(|bytes| serde_json::from_slice(&bytes).ok()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_signatures_are_stable_and_purpose_bound() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let one = hmac_with(b"key", "cursor", b"10");
        assert_eq!(one, hmac_with(b"key", "cursor", b"10"));
        assert_ne!(one, hmac_with(b"key", "download", b"10"));
        assert_ne!(one, hmac_with(b"other", "cursor", b"10"));
        assert!(constant_eq(&one, &one.clone()));
        assert!(!constant_eq(&one, &one[..5]));
    }

    #[test]
    fn random_tokens_are_long_and_distinct() {
        let a = random_token(32);
        let b = random_token(32);
        assert_eq!(a.len(), 43);
        assert_ne!(a, b);
        assert_eq!(unb64(&b64(b"hello")).unwrap(), b"hello");
        assert!(unb64("***").is_none());
    }
}
