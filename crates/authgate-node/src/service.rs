//! Dependency wiring: assembles the [`TokenService`] and seeds a demo client.

use std::sync::Arc;

use anyhow::{Context, Result};

use authgate_core::secret::hash_secret;
use authgate_core::{PolicyConfig, Stores, TokenService, TokenServiceConfig};
use authgate_infra::{
    MemoryAuthCodeStore, MemoryClientStore, MemoryRefreshStore, RsaSigner, SystemWallClock,
};
use authgate_resilience::{BreakerConfig, CircuitBreaker, Clock, SystemClock};
use authgate_types::{Client, ClientId, ClientType, GrantType, ScopeSet};

use crate::config::ServeArgs;

/// The demonstration client seeded when `--seed-demo` is set.
pub const DEMO_CLIENT_ID: &str = "demo-service";
/// The demonstration client's secret (dev only).
pub const DEMO_CLIENT_SECRET: &str = "demo-secret";
/// The demonstration client's redirect URI (Postman's OAuth callback).
pub const DEMO_REDIRECT_URI: &str = "https://oauth.pstmn.io/v1/callback";

/// A fully wired token service plus optional demo-client details.
pub struct Built {
    /// The assembled service.
    pub service: Arc<TokenService>,
    /// Whether a demo client was seeded.
    pub demo_seeded: bool,
}

/// Builds a token service from serve arguments.
///
/// # Errors
/// Fails if RSA key generation fails or a seeded value is invalid.
pub fn build_service(args: &ServeArgs) -> Result<Built> {
    let clients = MemoryClientStore::new();
    let demo_seeded = args.seed_demo;
    if demo_seeded {
        clients.upsert(demo_client()?);
    }

    let signer = RsaSigner::generate(
        args.key_bits,
        format!("authgate-{}", authgate_types::TokenId::new()),
        &args.issuer,
        &args.audience,
    )
    .context("failed to generate signing key")?;

    let breaker = Arc::new(CircuitBreaker::new(
        BreakerConfig::default(),
        Arc::new(SystemClock) as Arc<dyn Clock>,
    ));

    let config = TokenServiceConfig {
        issuer: args.issuer.clone(),
        audience: args.audience.clone(),
        access_ttl: args.access_ttl(),
        ..TokenServiceConfig::default()
    };
    let policy = PolicyConfig {
        rate_per_second: args.rate_per_second,
        ..PolicyConfig::default()
    };

    let service = TokenService::new(
        Stores::new(
            Arc::new(clients),
            Arc::new(MemoryAuthCodeStore::new()),
            Arc::new(MemoryRefreshStore::new()),
        ),
        Arc::new(signer),
        Arc::new(SystemWallClock),
        breaker,
        policy,
        config,
    );

    Ok(Built {
        service: Arc::new(service),
        demo_seeded,
    })
}

fn demo_client() -> Result<Client> {
    Ok(Client {
        id: ClientId::new(DEMO_CLIENT_ID).context("demo client id")?,
        secret_hash: Some(hash_secret(DEMO_CLIENT_SECRET)),
        redirect_uris: vec![
            DEMO_REDIRECT_URI.to_string(),
            "http://127.0.0.1:8080/callback".to_string(),
        ],
        allowed_scopes: ScopeSet::parse("read write").context("demo scopes")?,
        grant_types: vec![
            GrantType::ClientCredentials,
            GrantType::AuthorizationCode,
            GrantType::RefreshToken,
        ],
        client_type: ClientType::Confidential,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_with_demo_client() {
        let args = ServeArgs {
            key_bits: 2048,
            ..ServeArgs::default()
        };
        let built = build_service(&args).unwrap();
        assert!(built.demo_seeded);
        assert_eq!(built.service.issuer(), "http://127.0.0.1:8082");
    }

    #[test]
    fn demo_client_is_valid() {
        let c = demo_client().unwrap();
        assert!(c.is_confidential());
        assert!(c.allows_redirect(DEMO_REDIRECT_URI));
        assert!(c.allows_grant(GrantType::AuthorizationCode));
    }
}
