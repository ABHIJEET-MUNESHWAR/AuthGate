//! PKCE verification (RFC 7636). Pure functions over the challenge data.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use authgate_types::{PkceChallenge, PkceMethod};

/// Verifies a PKCE `code_verifier` against a stored challenge.
///
/// For `S256` the verifier is SHA-256 hashed and base64url-encoded (no
/// padding) before comparison; for `plain` the values are compared directly.
/// Comparison is constant-time to avoid leaking the challenge.
#[must_use]
pub fn verify(challenge: &PkceChallenge, verifier: &str) -> bool {
    let expected = match challenge.method {
        PkceMethod::S256 => {
            let digest = Sha256::digest(verifier.as_bytes());
            URL_SAFE_NO_PAD.encode(digest)
        }
        PkceMethod::Plain => verifier.to_string(),
    };
    expected
        .as_bytes()
        .ct_eq(challenge.challenge.as_bytes())
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s256_roundtrip() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let digest = Sha256::digest(verifier.as_bytes());
        let challenge = PkceChallenge {
            method: PkceMethod::S256,
            challenge: URL_SAFE_NO_PAD.encode(digest),
        };
        assert!(verify(&challenge, verifier));
        assert!(!verify(&challenge, "wrong-verifier"));
    }

    #[test]
    fn plain_match() {
        let challenge = PkceChallenge {
            method: PkceMethod::Plain,
            challenge: "abc123".into(),
        };
        assert!(verify(&challenge, "abc123"));
        assert!(!verify(&challenge, "abc124"));
    }
}
