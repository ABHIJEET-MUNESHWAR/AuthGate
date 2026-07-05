//! Latency benchmark for the token endpoint's hot path: one admission-controlled
//! `client_credentials` issuance (client auth + scope resolution + RS256 sign).
//!
//! Complexity: issuance is `O(1)` in admission (rate limiter + breaker are
//! constant-time) and `O(s)` in the number of requested scopes `s` for the
//! subset check, dominated by the constant-cost RSA signature. Space is `O(1)`.

use std::sync::Arc;

use criterion::{criterion_group, criterion_main, Criterion};

use authgate_core::secret::hash_secret;
use authgate_core::{PolicyConfig, Stores, TokenService, TokenServiceConfig};
use authgate_infra::{
    MemoryAuthCodeStore, MemoryClientStore, MemoryRefreshStore, RsaSigner, SystemWallClock,
};
use authgate_resilience::{BreakerConfig, CircuitBreaker, Clock, SystemClock};
use authgate_types::{Client, ClientId, ClientType, GrantType, ScopeSet, TokenGrant};

fn service() -> Arc<TokenService> {
    let client = Client {
        id: ClientId::new("bench").unwrap(),
        secret_hash: Some(hash_secret("secret")),
        redirect_uris: vec![],
        allowed_scopes: ScopeSet::parse("read write").unwrap(),
        grant_types: vec![GrantType::ClientCredentials],
        client_type: ClientType::Confidential,
    };
    let clients = Arc::new(MemoryClientStore::new().with(client));
    let signer = Arc::new(
        RsaSigner::generate(2048, "bench-key", "https://authgate.local", "authgate-api").unwrap(),
    );
    let breaker = Arc::new(CircuitBreaker::new(
        BreakerConfig::default(),
        Arc::new(SystemClock) as Arc<dyn Clock>,
    ));
    Arc::new(TokenService::new(
        Stores::new(
            clients,
            Arc::new(MemoryAuthCodeStore::new()),
            Arc::new(MemoryRefreshStore::new()),
        ),
        signer,
        Arc::new(SystemWallClock),
        breaker,
        PolicyConfig {
            rate_per_second: 0,
            ..PolicyConfig::default()
        },
        TokenServiceConfig::default(),
    ))
}

fn bench_issue(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let svc = service();

    c.bench_function("client_credentials_issue", |b| {
        b.to_async(&rt).iter(|| {
            let svc = svc.clone();
            async move {
                let resp = svc
                    .issue_token(
                        "bench",
                        Some("secret"),
                        TokenGrant::ClientCredentials {
                            scope: ScopeSet::parse("read").unwrap(),
                        },
                    )
                    .await
                    .unwrap();
                std::hint::black_box(resp);
            }
        });
    });
}

criterion_group!(benches, bench_issue);
criterion_main!(benches);
