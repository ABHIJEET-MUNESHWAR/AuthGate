//! JSON Web Key Set types for the `/.well-known/jwks.json` endpoint (RFC 7517).

use serde::{Deserialize, Serialize};

/// A single JSON Web Key (RSA public key, as used for RS256 verification).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    /// Key type (`RSA`).
    pub kty: String,
    /// Intended use (`sig`).
    #[serde(rename = "use")]
    pub use_: String,
    /// Algorithm (`RS256`).
    pub alg: String,
    /// Key id.
    pub kid: String,
    /// Modulus, base64url-encoded.
    pub n: String,
    /// Public exponent, base64url-encoded.
    pub e: String,
}

/// A set of JSON Web Keys.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Jwks {
    /// The keys.
    pub keys: Vec<Jwk>,
}

impl Jwks {
    /// Builds a key set from a single RSA public key.
    #[must_use]
    pub fn single(jwk: Jwk) -> Self {
        Self { keys: vec![jwk] }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwk_serializes_use_field() {
        let jwk = Jwk {
            kty: "RSA".into(),
            use_: "sig".into(),
            alg: "RS256".into(),
            kid: "k1".into(),
            n: "AQAB".into(),
            e: "AQAB".into(),
        };
        let json = serde_json::to_value(Jwks::single(jwk)).unwrap();
        assert_eq!(json["keys"][0]["use"], "sig");
        assert_eq!(json["keys"][0]["kty"], "RSA");
    }
}
