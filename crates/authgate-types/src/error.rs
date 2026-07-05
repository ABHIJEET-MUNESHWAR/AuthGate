//! Error types: input validation and the standard OAuth 2.0 error codes.

use thiserror::Error;

/// A violated input invariant.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InvalidInput {
    /// A required field was empty.
    #[error("{field} must not be empty")]
    Empty {
        /// The offending field.
        field: &'static str,
    },
    /// A field exceeded its maximum length.
    #[error("{field} exceeds maximum length of {max}")]
    TooLong {
        /// The offending field.
        field: &'static str,
        /// The maximum length.
        max: usize,
    },
    /// A field contained illegal characters.
    #[error("{field} contains illegal characters")]
    Illegal {
        /// The offending field.
        field: &'static str,
    },
    /// An identifier could not be parsed.
    #[error("invalid {kind} identifier")]
    InvalidId {
        /// The identifier kind.
        kind: &'static str,
    },
}

/// The OAuth 2.0 error responses (RFC 6749 §5.2 and §4.1.2.1).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OAuthError {
    /// The request is missing a parameter or is otherwise malformed.
    #[error("invalid_request: {0}")]
    InvalidRequest(String),
    /// Client authentication failed.
    #[error("invalid_client: {0}")]
    InvalidClient(String),
    /// The grant (code, credentials, refresh token) is invalid or expired.
    #[error("invalid_grant: {0}")]
    InvalidGrant(String),
    /// The client is not authorized to use this grant type.
    #[error("unauthorized_client: {0}")]
    UnauthorizedClient(String),
    /// The grant type is not supported.
    #[error("unsupported_grant_type: {0}")]
    UnsupportedGrantType(String),
    /// The requested scope is invalid or exceeds what is granted.
    #[error("invalid_scope: {0}")]
    InvalidScope(String),
    /// The resource owner denied the request.
    #[error("access_denied: {0}")]
    AccessDenied(String),
    /// The server encountered an unexpected error.
    #[error("server_error: {0}")]
    ServerError(String),
}

impl OAuthError {
    /// The RFC 6749 `error` code string.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "invalid_request",
            Self::InvalidClient(_) => "invalid_client",
            Self::InvalidGrant(_) => "invalid_grant",
            Self::UnauthorizedClient(_) => "unauthorized_client",
            Self::UnsupportedGrantType(_) => "unsupported_grant_type",
            Self::InvalidScope(_) => "invalid_scope",
            Self::AccessDenied(_) => "access_denied",
            Self::ServerError(_) => "server_error",
        }
    }

    /// The human-readable description portion.
    #[must_use]
    pub fn description(&self) -> String {
        match self {
            Self::InvalidRequest(m)
            | Self::InvalidClient(m)
            | Self::InvalidGrant(m)
            | Self::UnauthorizedClient(m)
            | Self::UnsupportedGrantType(m)
            | Self::InvalidScope(m)
            | Self::AccessDenied(m)
            | Self::ServerError(m) => m.clone(),
        }
    }

    /// The HTTP status the error maps to (401 for client auth, else 400).
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::InvalidClient(_) => 401,
            Self::ServerError(_) => 500,
            _ => 400,
        }
    }
}

impl From<InvalidInput> for OAuthError {
    fn from(e: InvalidInput) -> Self {
        Self::InvalidRequest(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_status_are_stable() {
        assert_eq!(
            OAuthError::InvalidClient("x".into()).code(),
            "invalid_client"
        );
        assert_eq!(OAuthError::InvalidClient("x".into()).http_status(), 401);
        assert_eq!(OAuthError::InvalidGrant("x".into()).http_status(), 400);
        assert_eq!(OAuthError::ServerError("x".into()).http_status(), 500);
    }

    #[test]
    fn description_is_extracted() {
        assert_eq!(
            OAuthError::InvalidScope("bad scope".into()).description(),
            "bad scope"
        );
    }
}
