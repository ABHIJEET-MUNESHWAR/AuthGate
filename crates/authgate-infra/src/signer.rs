//! An RS256 JWT signer backed by an RSA key pair, exposing its public key as a
//! JWK for the discovery endpoint.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rsa::pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey, LineEnding};
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};

use authgate_core::error::PortError;
use authgate_core::ports::TokenSigner;
use authgate_types::{AccessClaims, Jwk, Jwks};

/// Default RSA modulus size for generated keys.
pub const DEFAULT_KEY_BITS: usize = 2048;

/// An RS256 signer holding one RSA key pair.
pub struct RsaSigner {
    kid: String,
    issuer: String,
    audience: String,
    encoding: EncodingKey,
    decoding: DecodingKey,
    jwks: Jwks,
}

impl RsaSigner {
    /// Generates a fresh RSA key pair and builds a signer.
    ///
    /// # Errors
    /// Returns [`PortError::Crypto`] if key generation or PEM encoding fails.
    pub fn generate(
        bits: usize,
        kid: impl Into<String>,
        issuer: impl Into<String>,
        audience: impl Into<String>,
    ) -> Result<Self, PortError> {
        let mut rng = rand::thread_rng();
        let private = RsaPrivateKey::new(&mut rng, bits)
            .map_err(|e| PortError::Crypto(format!("key generation failed: {e}")))?;
        Self::from_private_key(&private, kid, issuer, audience)
    }

    /// Builds a signer from an existing PKCS#1 PEM private key.
    ///
    /// # Errors
    /// Returns [`PortError::Crypto`] if the PEM is invalid.
    pub fn from_pkcs1_pem(
        pem: &str,
        kid: impl Into<String>,
        issuer: impl Into<String>,
        audience: impl Into<String>,
    ) -> Result<Self, PortError> {
        use rsa::pkcs1::DecodeRsaPrivateKey;
        let private = RsaPrivateKey::from_pkcs1_pem(pem)
            .map_err(|e| PortError::Crypto(format!("invalid private key PEM: {e}")))?;
        Self::from_private_key(&private, kid, issuer, audience)
    }

    fn from_private_key(
        private: &RsaPrivateKey,
        kid: impl Into<String>,
        issuer: impl Into<String>,
        audience: impl Into<String>,
    ) -> Result<Self, PortError> {
        let kid = kid.into();
        let public = RsaPublicKey::from(private);

        let priv_pem = private
            .to_pkcs1_pem(LineEnding::LF)
            .map_err(|e| PortError::Crypto(format!("private PEM encode failed: {e}")))?;
        let pub_pem = public
            .to_pkcs1_pem(LineEnding::LF)
            .map_err(|e| PortError::Crypto(format!("public PEM encode failed: {e}")))?;

        let encoding = EncodingKey::from_rsa_pem(priv_pem.as_bytes())
            .map_err(|e| PortError::Crypto(format!("encoding key: {e}")))?;
        let decoding = DecodingKey::from_rsa_pem(pub_pem.as_bytes())
            .map_err(|e| PortError::Crypto(format!("decoding key: {e}")))?;

        let jwk = Jwk {
            kty: "RSA".into(),
            use_: "sig".into(),
            alg: "RS256".into(),
            kid: kid.clone(),
            n: URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
            e: URL_SAFE_NO_PAD.encode(public.e().to_bytes_be()),
        };

        Ok(Self {
            kid,
            issuer: issuer.into(),
            audience: audience.into(),
            encoding,
            decoding,
            jwks: Jwks::single(jwk),
        })
    }
}

impl TokenSigner for RsaSigner {
    fn sign(&self, claims: &AccessClaims) -> Result<String, PortError> {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.kid.clone());
        encode(&header, claims, &self.encoding)
            .map_err(|e| PortError::Crypto(format!("sign failed: {e}")))
    }

    fn verify(&self, token: &str) -> Result<AccessClaims, PortError> {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.issuer.as_str()]);
        validation.set_audience(&[self.audience.as_str()]);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        decode::<AccessClaims>(token, &self.decoding, &validation)
            .map(|data| data.claims)
            .map_err(|e| PortError::Crypto(format!("verify failed: {e}")))
    }

    fn jwks(&self) -> Jwks {
        self.jwks.clone()
    }

    fn key_id(&self) -> String {
        self.kid.clone()
    }
}

impl std::fmt::Debug for RsaSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaSigner")
            .field("kid", &self.kid)
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(exp: i64) -> AccessClaims {
        AccessClaims {
            iss: "https://authgate.local".into(),
            sub: "user-1".into(),
            aud: "authgate-api".into(),
            exp,
            iat: 1_700_000_000,
            nbf: 1_700_000_000,
            jti: "jti-1".into(),
            scope: "read write".into(),
            client_id: "svc".into(),
        }
    }

    fn signer() -> RsaSigner {
        RsaSigner::generate(2048, "test-key", "https://authgate.local", "authgate-api").unwrap()
    }

    #[test]
    fn sign_then_verify_roundtrips() {
        let s = signer();
        let far_future = chrono::Utc::now().timestamp() + 3600;
        let token = s.sign(&claims(far_future)).unwrap();
        let recovered = s.verify(&token).unwrap();
        assert_eq!(recovered.sub, "user-1");
        assert_eq!(recovered.scope, "read write");
    }

    #[test]
    fn expired_token_fails_verification() {
        let s = signer();
        let past = chrono::Utc::now().timestamp() - 10_000;
        let token = s.sign(&claims(past)).unwrap();
        assert!(s.verify(&token).is_err());
    }

    #[test]
    fn tampered_token_fails() {
        let s = signer();
        let far_future = chrono::Utc::now().timestamp() + 3600;
        let mut token = s.sign(&claims(far_future)).unwrap();
        token.push('x');
        assert!(s.verify(&token).is_err());
    }

    #[test]
    fn jwks_exposes_rsa_public_key() {
        let s = signer();
        let jwks = s.jwks();
        assert_eq!(jwks.keys.len(), 1);
        assert_eq!(jwks.keys[0].kty, "RSA");
        assert_eq!(jwks.keys[0].alg, "RS256");
        assert_eq!(jwks.keys[0].kid, "test-key");
        assert!(!jwks.keys[0].n.is_empty());
        assert_eq!(s.key_id(), "test-key");
    }

    #[test]
    fn key_from_another_signer_cannot_verify() {
        let a = signer();
        let b = signer();
        let far_future = chrono::Utc::now().timestamp() + 3600;
        let token = a.sign(&claims(far_future)).unwrap();
        assert!(b.verify(&token).is_err());
    }
}
