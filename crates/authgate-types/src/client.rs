//! OAuth client registration model.

use serde::{Deserialize, Serialize};

use crate::ids::ClientId;
use crate::scope::ScopeSet;

/// Whether a client can keep a secret confidential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientType {
    /// A server-side client that authenticates with a secret.
    Confidential,
    /// A client that cannot hold a secret (SPA, native app) — must use PKCE.
    Public,
}

/// The grant types a client may use (RFC 6749).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantType {
    /// Machine-to-machine, no user (RFC 6749 §4.4).
    ClientCredentials,
    /// Interactive user authorization with a code (RFC 6749 §4.1).
    AuthorizationCode,
    /// Exchange a refresh token for a new access token (RFC 6749 §6).
    RefreshToken,
}

impl GrantType {
    /// The wire string for the `grant_type` parameter.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientCredentials => "client_credentials",
            Self::AuthorizationCode => "authorization_code",
            Self::RefreshToken => "refresh_token",
        }
    }

    /// Parses a `grant_type` parameter value.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "client_credentials" => Some(Self::ClientCredentials),
            "authorization_code" => Some(Self::AuthorizationCode),
            "refresh_token" => Some(Self::RefreshToken),
            _ => None,
        }
    }
}

/// A registered OAuth client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Client {
    /// The client identifier.
    pub id: ClientId,
    /// SHA-256 (hex) of the client secret, if confidential.
    pub secret_hash: Option<String>,
    /// Registered redirect URIs (exact-match required).
    pub redirect_uris: Vec<String>,
    /// The maximal scope set this client may be granted.
    pub allowed_scopes: ScopeSet,
    /// The grant types this client may use.
    pub grant_types: Vec<GrantType>,
    /// Public or confidential.
    pub client_type: ClientType,
}

impl Client {
    /// Whether the client is confidential.
    #[must_use]
    pub const fn is_confidential(&self) -> bool {
        matches!(self.client_type, ClientType::Confidential)
    }

    /// Whether the client may use the given grant type.
    #[must_use]
    pub fn allows_grant(&self, grant: GrantType) -> bool {
        self.grant_types.contains(&grant)
    }

    /// Whether the given redirect URI is registered (exact match).
    #[must_use]
    pub fn allows_redirect(&self, uri: &str) -> bool {
        self.redirect_uris.iter().any(|u| u == uri)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_type_roundtrip() {
        assert_eq!(
            GrantType::parse("refresh_token"),
            Some(GrantType::RefreshToken)
        );
        assert_eq!(GrantType::RefreshToken.as_str(), "refresh_token");
        assert_eq!(GrantType::parse("nope"), None);
    }

    #[test]
    fn client_predicates() {
        let client = Client {
            id: ClientId::new("svc").unwrap(),
            secret_hash: Some("abc".into()),
            redirect_uris: vec!["https://app/cb".into()],
            allowed_scopes: ScopeSet::parse("read write").unwrap(),
            grant_types: vec![GrantType::ClientCredentials],
            client_type: ClientType::Confidential,
        };
        assert!(client.is_confidential());
        assert!(client.allows_grant(GrantType::ClientCredentials));
        assert!(!client.allows_grant(GrantType::RefreshToken));
        assert!(client.allows_redirect("https://app/cb"));
        assert!(!client.allows_redirect("https://evil/cb"));
    }
}
