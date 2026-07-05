//! Authorization grants: PKCE challenges, issued authorization codes, and the
//! parsed token-request variants.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ids::{ClientId, SubjectId};
use crate::scope::ScopeSet;

/// A PKCE code challenge (RFC 7636).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkceChallenge {
    /// `S256` or `plain`.
    pub method: PkceMethod,
    /// The challenge value.
    pub challenge: String,
}

/// The PKCE transformation method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PkceMethod {
    /// SHA-256 of the verifier, base64url-encoded (recommended).
    S256,
    /// The verifier itself (discouraged).
    Plain,
}

impl PkceMethod {
    /// Parses a `code_challenge_method` value (default `plain` per RFC 7636).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "S256" => Some(Self::S256),
            "plain" => Some(Self::Plain),
            _ => None,
        }
    }
}

/// An issued authorization code awaiting exchange.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationCode {
    /// The opaque code value.
    pub code: String,
    /// The client the code was issued to.
    pub client_id: ClientId,
    /// The redirect URI the code was bound to.
    pub redirect_uri: String,
    /// The scopes approved.
    pub scope: ScopeSet,
    /// The authenticated subject.
    pub subject: SubjectId,
    /// The PKCE challenge, if the request used PKCE.
    pub pkce: Option<PkceChallenge>,
    /// Expiry (codes are short-lived).
    pub expires_at: DateTime<Utc>,
}

impl AuthorizationCode {
    /// Whether the code is expired at `now`.
    #[must_use]
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }
}

/// A parsed, validated token request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenGrant {
    /// `grant_type=client_credentials`.
    ClientCredentials {
        /// Optionally narrowed scope.
        scope: ScopeSet,
    },
    /// `grant_type=authorization_code`.
    AuthorizationCode {
        /// The code to redeem.
        code: String,
        /// The redirect URI (must match the code's binding).
        redirect_uri: String,
        /// The PKCE verifier, if PKCE was used.
        code_verifier: Option<String>,
    },
    /// `grant_type=refresh_token`.
    RefreshToken {
        /// The refresh token value.
        refresh_token: String,
        /// Optionally narrowed scope (must be a subset of the original).
        scope: Option<ScopeSet>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn pkce_method_parse() {
        assert_eq!(PkceMethod::parse("S256"), Some(PkceMethod::S256));
        assert_eq!(PkceMethod::parse("plain"), Some(PkceMethod::Plain));
        assert_eq!(PkceMethod::parse("md5"), None);
    }

    #[test]
    fn code_expiry() {
        let code = AuthorizationCode {
            code: "abc".into(),
            client_id: ClientId::new("svc").unwrap(),
            redirect_uri: "https://app/cb".into(),
            scope: ScopeSet::new(),
            subject: SubjectId::new(),
            pkce: None,
            expires_at: Utc::now() - Duration::seconds(1),
        };
        assert!(code.is_expired(Utc::now()));
    }
}
