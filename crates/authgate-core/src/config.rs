//! Configuration for the token service and its resilience policy.

use std::time::Duration;

use authgate_resilience::{BreakerConfig, RetryPolicy};

/// Timings and identity for issued tokens.
#[derive(Debug, Clone)]
pub struct TokenServiceConfig {
    /// The `iss` claim and discovery issuer URL.
    pub issuer: String,
    /// The default `aud` claim (resource server identifier).
    pub audience: String,
    /// Access-token lifetime.
    pub access_ttl: Duration,
    /// Refresh-token lifetime.
    pub refresh_ttl: Duration,
    /// Authorization-code lifetime (short).
    pub auth_code_ttl: Duration,
    /// Whether to issue refresh tokens for the authorization-code grant.
    pub issue_refresh_tokens: bool,
}

impl Default for TokenServiceConfig {
    fn default() -> Self {
        Self {
            issuer: "https://authgate.local".to_string(),
            audience: "authgate-api".to_string(),
            access_ttl: Duration::from_secs(3600),
            refresh_ttl: Duration::from_secs(60 * 60 * 24 * 14),
            auth_code_ttl: Duration::from_secs(60),
            issue_refresh_tokens: true,
        }
    }
}

impl TokenServiceConfig {
    /// Access-token lifetime in whole seconds (for the `expires_in` field).
    #[must_use]
    pub fn access_ttl_secs(&self) -> i64 {
        i64::try_from(self.access_ttl.as_secs()).unwrap_or(i64::MAX)
    }
}

/// Admission-control and fault-tolerance policy for the token endpoint.
#[derive(Debug, Clone)]
pub struct PolicyConfig {
    /// Maximum token requests admitted per second (0 disables limiting).
    pub rate_per_second: u32,
    /// Circuit-breaker configuration guarding the signer + stores.
    pub breaker: BreakerConfig,
    /// Retry policy for transient store failures.
    pub retry: RetryPolicy,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            rate_per_second: 200,
            breaker: BreakerConfig::default(),
            retry: RetryPolicy::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sane() {
        let cfg = TokenServiceConfig::default();
        assert_eq!(cfg.access_ttl_secs(), 3600);
        assert!(cfg.issue_refresh_tokens);
        assert_eq!(PolicyConfig::default().rate_per_second, 200);
    }
}
