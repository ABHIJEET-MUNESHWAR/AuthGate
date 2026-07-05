//! OAuth 2.0 protocol plumbing: request forms, client-authentication parsing,
//! grant construction, error mapping, and the OIDC discovery document.
//!
//! These are spec-mandated REST/form-encoded endpoints (RFC 6749 §4, RFC 7662,
//! RFC 7009, OpenID Connect Discovery). GraphQL is used for the administration
//! surface only — see the `authgate-api` crate.

use axum::http::header::AUTHORIZATION;
use axum::http::HeaderMap;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};

use authgate_core::CoreError;
use authgate_types::{OAuthError, PkceChallenge, PkceMethod, ScopeSet, TokenGrant};

/// The `application/x-www-form-urlencoded` body of a token request.
#[derive(Debug, Default, Deserialize)]
pub struct TokenForm {
    /// The grant type.
    pub grant_type: Option<String>,
    /// Requested scope (space-delimited).
    pub scope: Option<String>,
    /// Authorization code (authorization_code grant).
    pub code: Option<String>,
    /// Redirect URI (authorization_code grant).
    pub redirect_uri: Option<String>,
    /// PKCE verifier (authorization_code grant).
    pub code_verifier: Option<String>,
    /// Refresh token (refresh_token grant).
    pub refresh_token: Option<String>,
    /// Client id (client_secret_post auth).
    pub client_id: Option<String>,
    /// Client secret (client_secret_post auth).
    pub client_secret: Option<String>,
}

/// The token endpoint's introspection form (RFC 7662).
#[derive(Debug, Deserialize)]
pub struct IntrospectForm {
    /// The token to introspect.
    pub token: String,
    /// Optional hint (ignored — we inspect the token directly).
    #[serde(default)]
    pub token_type_hint: Option<String>,
}

/// The revocation form (RFC 7009).
#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    /// The token to revoke.
    pub token: String,
    /// Optional hint.
    #[serde(default)]
    pub token_type_hint: Option<String>,
}

/// The authorization endpoint's query parameters (RFC 6749 §4.1.1 + PKCE).
#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    /// Must be `code`.
    pub response_type: String,
    /// The requesting client.
    pub client_id: String,
    /// The redirect URI.
    pub redirect_uri: String,
    /// Requested scope.
    #[serde(default)]
    pub scope: Option<String>,
    /// Opaque state echoed back to the client.
    #[serde(default)]
    pub state: Option<String>,
    /// PKCE challenge.
    #[serde(default)]
    pub code_challenge: Option<String>,
    /// PKCE challenge method (`S256` or `plain`).
    #[serde(default)]
    pub code_challenge_method: Option<String>,
}

/// Resolved client credentials from either HTTP Basic or the request body.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClientAuth {
    /// The client id, if any.
    pub client_id: Option<String>,
    /// The client secret, if any.
    pub client_secret: Option<String>,
}

/// Extracts client credentials, preferring HTTP Basic (`client_secret_basic`)
/// over form parameters (`client_secret_post`).
#[must_use]
pub fn extract_client_auth(
    headers: &HeaderMap,
    form_id: Option<String>,
    form_secret: Option<String>,
) -> ClientAuth {
    if let Some((id, secret)) = parse_basic(headers) {
        return ClientAuth {
            client_id: Some(id),
            client_secret: Some(secret),
        };
    }
    ClientAuth {
        client_id: form_id,
        client_secret: form_secret,
    }
}

fn parse_basic(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let b64 = raw.strip_prefix("Basic ")?;
    let decoded = STANDARD.decode(b64.trim()).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (id, secret) = text.split_once(':')?;
    Some((id.to_string(), secret.to_string()))
}

/// Parses a token form into a validated [`TokenGrant`].
///
/// # Errors
/// Returns an [`OAuthError`] for missing/invalid parameters or an unsupported
/// grant type.
pub fn parse_grant(form: &TokenForm) -> Result<TokenGrant, OAuthError> {
    let grant_type = form
        .grant_type
        .as_deref()
        .ok_or_else(|| OAuthError::InvalidRequest("grant_type is required".into()))?;

    match grant_type {
        "client_credentials" => {
            let scope = parse_scope(form.scope.as_deref())?;
            Ok(TokenGrant::ClientCredentials { scope })
        }
        "authorization_code" => {
            let code = require(&form.code, "code")?;
            let redirect_uri = require(&form.redirect_uri, "redirect_uri")?;
            Ok(TokenGrant::AuthorizationCode {
                code,
                redirect_uri,
                code_verifier: form.code_verifier.clone(),
            })
        }
        "refresh_token" => {
            let refresh_token = require(&form.refresh_token, "refresh_token")?;
            let scope = match form.scope.as_deref() {
                Some(s) if !s.trim().is_empty() => Some(parse_scope(Some(s))?),
                _ => None,
            };
            Ok(TokenGrant::RefreshToken {
                refresh_token,
                scope,
            })
        }
        other => Err(OAuthError::UnsupportedGrantType(format!(
            "grant_type '{other}' is not supported"
        ))),
    }
}

/// Builds a PKCE challenge from authorize query parameters, if present.
///
/// # Errors
/// Returns [`OAuthError`] if the challenge method is unrecognized.
pub fn parse_pkce(query: &AuthorizeQuery) -> Result<Option<PkceChallenge>, OAuthError> {
    match &query.code_challenge {
        None => Ok(None),
        Some(challenge) => {
            // RFC 7636 §4.3: default method is `plain` when omitted.
            let method = match query.code_challenge_method.as_deref() {
                None => PkceMethod::Plain,
                Some(raw) => PkceMethod::parse(raw).ok_or_else(|| {
                    OAuthError::InvalidRequest(format!("unsupported code_challenge_method '{raw}'"))
                })?,
            };
            Ok(Some(PkceChallenge {
                method,
                challenge: challenge.clone(),
            }))
        }
    }
}

fn parse_scope(raw: Option<&str>) -> Result<ScopeSet, OAuthError> {
    ScopeSet::parse(raw.unwrap_or(""))
        .map_err(|e| OAuthError::InvalidScope(format!("invalid scope: {e}")))
}

fn require(value: &Option<String>, field: &str) -> Result<String, OAuthError> {
    value
        .clone()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| OAuthError::InvalidRequest(format!("{field} is required")))
}

/// The `{ error, error_description }` body plus HTTP status for a failure.
#[must_use]
pub fn error_body(err: &CoreError) -> (u16, Value) {
    let description = match err {
        CoreError::OAuth(e) => e.description(),
        other => other.to_string(),
    };
    (
        err.http_status(),
        json!({ "error": err.code(), "error_description": description }),
    )
}

/// Builds the OpenID Connect discovery document for `issuer`.
#[must_use]
pub fn discovery_document(issuer: &str) -> Value {
    json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "introspection_endpoint": format!("{issuer}/oauth/introspect"),
        "revocation_endpoint": format!("{issuer}/oauth/revoke"),
        "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
        "response_types_supported": ["code"],
        "grant_types_supported": [
            "client_credentials", "authorization_code", "refresh_token"
        ],
        "token_endpoint_auth_methods_supported": [
            "client_secret_basic", "client_secret_post"
        ],
        "code_challenge_methods_supported": ["S256", "plain"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["read", "write"]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_client_credentials() {
        let form = TokenForm {
            grant_type: Some("client_credentials".into()),
            scope: Some("read write".into()),
            ..Default::default()
        };
        let grant = parse_grant(&form).unwrap();
        assert!(matches!(grant, TokenGrant::ClientCredentials { .. }));
    }

    #[test]
    fn authorization_code_requires_code_and_redirect() {
        let form = TokenForm {
            grant_type: Some("authorization_code".into()),
            code: Some("abc".into()),
            ..Default::default()
        };
        let err = parse_grant(&form).unwrap_err();
        assert_eq!(err.code(), "invalid_request");
    }

    #[test]
    fn unsupported_grant() {
        let form = TokenForm {
            grant_type: Some("password".into()),
            ..Default::default()
        };
        assert_eq!(
            parse_grant(&form).unwrap_err().code(),
            "unsupported_grant_type"
        );
    }

    #[test]
    fn refresh_without_scope_is_none() {
        let form = TokenForm {
            grant_type: Some("refresh_token".into()),
            refresh_token: Some("r1".into()),
            ..Default::default()
        };
        match parse_grant(&form).unwrap() {
            TokenGrant::RefreshToken { scope, .. } => assert!(scope.is_none()),
            _ => panic!("expected refresh"),
        }
    }

    #[test]
    fn basic_auth_takes_precedence() {
        let mut headers = HeaderMap::new();
        let creds = STANDARD.encode("svc:secret");
        headers.insert(AUTHORIZATION, format!("Basic {creds}").parse().unwrap());
        let auth = extract_client_auth(&headers, Some("form-id".into()), None);
        assert_eq!(auth.client_id.as_deref(), Some("svc"));
        assert_eq!(auth.client_secret.as_deref(), Some("secret"));
    }

    #[test]
    fn form_auth_fallback() {
        let headers = HeaderMap::new();
        let auth = extract_client_auth(&headers, Some("svc".into()), Some("s".into()));
        assert_eq!(auth.client_id.as_deref(), Some("svc"));
    }

    #[test]
    fn pkce_defaults_to_plain() {
        let q = AuthorizeQuery {
            response_type: "code".into(),
            client_id: "svc".into(),
            redirect_uri: "https://app/cb".into(),
            scope: None,
            state: None,
            code_challenge: Some("chal".into()),
            code_challenge_method: None,
        };
        let pkce = parse_pkce(&q).unwrap().unwrap();
        assert_eq!(pkce.method, PkceMethod::Plain);
    }

    #[test]
    fn pkce_rejects_unknown_method() {
        let q = AuthorizeQuery {
            response_type: "code".into(),
            client_id: "svc".into(),
            redirect_uri: "https://app/cb".into(),
            scope: None,
            state: None,
            code_challenge: Some("chal".into()),
            code_challenge_method: Some("md5".into()),
        };
        assert!(parse_pkce(&q).is_err());
    }

    #[test]
    fn discovery_has_endpoints() {
        let doc = discovery_document("https://auth.example");
        assert_eq!(doc["issuer"], "https://auth.example");
        assert_eq!(doc["token_endpoint"], "https://auth.example/oauth/token");
        assert_eq!(
            doc["jwks_uri"],
            "https://auth.example/.well-known/jwks.json"
        );
    }

    #[test]
    fn error_body_maps_status() {
        let (status, body) = error_body(&CoreError::from(OAuthError::InvalidClient("no".into())));
        assert_eq!(status, 401);
        assert_eq!(body["error"], "invalid_client");
    }
}
