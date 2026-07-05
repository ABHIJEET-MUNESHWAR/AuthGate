//! Access-token claims and the wire responses for token issuance and
//! introspection.

use serde::{Deserialize, Serialize};

/// The token type — always `Bearer` here (RFC 6750).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum TokenType {
    /// A bearer token.
    Bearer,
}

impl TokenType {
    /// The wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        "Bearer"
    }
}

/// The registered + custom claims carried by a JWT access token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessClaims {
    /// Issuer (the authorization server URL).
    pub iss: String,
    /// Subject — the resource owner, or the client for client-credentials.
    pub sub: String,
    /// Audience — the resource server(s).
    pub aud: String,
    /// Expiry (seconds since epoch).
    pub exp: i64,
    /// Issued-at (seconds since epoch).
    pub iat: i64,
    /// Not-before (seconds since epoch).
    pub nbf: i64,
    /// JWT id.
    pub jti: String,
    /// Space-delimited granted scopes.
    pub scope: String,
    /// The client the token was issued to.
    pub client_id: String,
}

impl AccessClaims {
    /// Whether a given scope is present.
    #[must_use]
    pub fn has_scope(&self, name: &str) -> bool {
        self.scope.split_whitespace().any(|s| s == name)
    }
}

/// A successful token response (RFC 6749 §5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenResponse {
    /// The signed JWT access token.
    pub access_token: String,
    /// The token type (`Bearer`).
    pub token_type: TokenType,
    /// Lifetime in seconds.
    pub expires_in: i64,
    /// Granted scope (space-delimited).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// An optional refresh token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
}

/// The response to a token introspection request (RFC 7662 §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntrospectionResponse {
    /// Whether the token is currently active.
    pub active: bool,
    /// Granted scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// The client the token was issued to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// The subject.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    /// Expiry (epoch seconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    /// Issued-at (epoch seconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    /// Token type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
}

impl IntrospectionResponse {
    /// The canonical "inactive token" response (RFC 7662 requires only
    /// `active: false` for invalid/expired/unknown tokens).
    #[must_use]
    pub fn inactive() -> Self {
        Self {
            active: false,
            scope: None,
            client_id: None,
            sub: None,
            exp: None,
            iat: None,
            token_type: None,
        }
    }

    /// Builds an active response from access claims.
    #[must_use]
    pub fn active(claims: &AccessClaims) -> Self {
        Self {
            active: true,
            scope: Some(claims.scope.clone()),
            client_id: Some(claims.client_id.clone()),
            sub: Some(claims.sub.clone()),
            exp: Some(claims.exp),
            iat: Some(claims.iat),
            token_type: Some(TokenType::Bearer.as_str().to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims() -> AccessClaims {
        AccessClaims {
            iss: "https://auth".into(),
            sub: "user-1".into(),
            aud: "api".into(),
            exp: 2000,
            iat: 1000,
            nbf: 1000,
            jti: "jti-1".into(),
            scope: "read write".into(),
            client_id: "svc".into(),
        }
    }

    #[test]
    fn has_scope_works() {
        let c = claims();
        assert!(c.has_scope("read"));
        assert!(!c.has_scope("admin"));
    }

    #[test]
    fn introspection_active_from_claims() {
        let resp = IntrospectionResponse::active(&claims());
        assert!(resp.active);
        assert_eq!(resp.scope.as_deref(), Some("read write"));
        assert_eq!(resp.token_type.as_deref(), Some("Bearer"));
    }

    #[test]
    fn inactive_has_only_active_false() {
        let resp = IntrospectionResponse::inactive();
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json, serde_json::json!({ "active": false }));
    }

    #[test]
    fn token_response_omits_none() {
        let resp = TokenResponse {
            access_token: "jwt".into(),
            token_type: TokenType::Bearer,
            expires_in: 3600,
            scope: None,
            refresh_token: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json.get("scope"), None);
        assert_eq!(json.get("refresh_token"), None);
        assert_eq!(json["token_type"], "Bearer");
    }
}
