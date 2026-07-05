//! Error taxonomy for the core: port (I/O) failures and orchestration errors.

use authgate_types::OAuthError;
use thiserror::Error;

/// A failure originating from an adapter behind a port (store, signer, clock).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PortError {
    /// The backing resource was unavailable (network, pool exhaustion).
    #[error("resource unavailable: {0}")]
    Unavailable(String),
    /// The operation exceeded its deadline.
    #[error("operation timed out")]
    Timeout,
    /// The stored data could not be (de)serialized or was corrupt.
    #[error("data error: {0}")]
    Data(String),
    /// A cryptographic operation failed.
    #[error("crypto error: {0}")]
    Crypto(String),
}

impl PortError {
    /// Whether retrying the operation might succeed.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::Unavailable(_) | Self::Timeout)
    }
}

/// The result of a core operation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreError {
    /// A protocol-level OAuth error to be surfaced to the client verbatim.
    #[error(transparent)]
    OAuth(#[from] OAuthError),
    /// The request was admitted-rejected by the rate limiter.
    #[error("rate limited")]
    RateLimited,
    /// The circuit breaker is open; the dependency is unhealthy.
    #[error("circuit open")]
    BreakerOpen,
    /// An internal port failure not attributable to the client.
    #[error("internal error: {0}")]
    Internal(String),
}

impl CoreError {
    /// A stable machine-readable code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::OAuth(e) => e.code(),
            Self::RateLimited => "rate_limited",
            Self::BreakerOpen => "temporarily_unavailable",
            Self::Internal(_) => "server_error",
        }
    }

    /// The HTTP status for the error.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::OAuth(e) => e.http_status(),
            Self::RateLimited => 429,
            Self::BreakerOpen => 503,
            Self::Internal(_) => 500,
        }
    }

    /// Whether this is an admission-control rejection (not the client's fault).
    #[must_use]
    pub const fn is_admission_rejection(&self) -> bool {
        matches!(self, Self::RateLimited | Self::BreakerOpen)
    }
}

impl From<PortError> for CoreError {
    fn from(e: PortError) -> Self {
        Self::Internal(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_error_retryable() {
        assert!(PortError::Timeout.is_retryable());
        assert!(PortError::Unavailable("x".into()).is_retryable());
        assert!(!PortError::Data("x".into()).is_retryable());
    }

    #[test]
    fn core_error_mapping() {
        assert_eq!(CoreError::RateLimited.http_status(), 429);
        assert_eq!(CoreError::BreakerOpen.http_status(), 503);
        assert!(CoreError::BreakerOpen.is_admission_rejection());
        let oauth: CoreError = OAuthError::InvalidClient("no".into()).into();
        assert_eq!(oauth.code(), "invalid_client");
        assert_eq!(oauth.http_status(), 401);
    }

    #[test]
    fn port_error_becomes_internal() {
        let e: CoreError = PortError::Data("corrupt".into()).into();
        assert_eq!(e.code(), "server_error");
    }
}
