//! Client-secret hashing and opaque-token generation.
//!
//! Secrets are stored as SHA-256 hex digests and compared in constant time.
//! (For a production deployment with human-set passwords prefer Argon2/bcrypt;
//! client secrets are high-entropy machine credentials for which a fast hash is
//! appropriate and this keeps the dependency surface minimal.)

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Hashes a client secret to a lowercase hex SHA-256 digest.
#[must_use]
pub fn hash_secret(secret: &str) -> String {
    let digest = Sha256::digest(secret.as_bytes());
    hex(&digest)
}

/// Verifies a presented secret against a stored hex digest, in constant time.
#[must_use]
pub fn verify_secret(secret: &str, stored_hex: &str) -> bool {
    let computed = hash_secret(secret);
    computed.as_bytes().ct_eq(stored_hex.as_bytes()).into()
}

/// Generates a URL-safe, base64url (no padding) opaque token with `bytes` of
/// entropy — used for authorization codes and refresh tokens.
#[must_use]
pub fn generate_opaque(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(&buf)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_stable_and_verifies() {
        let h = hash_secret("s3cr3t");
        assert_eq!(h.len(), 64);
        assert!(verify_secret("s3cr3t", &h));
        assert!(!verify_secret("wrong", &h));
    }

    #[test]
    fn opaque_tokens_are_unique_and_sized() {
        let a = generate_opaque(32);
        let b = generate_opaque(32);
        assert_ne!(a, b);
        // 32 bytes -> 43 base64url chars (no padding).
        assert_eq!(a.len(), 43);
    }
}
