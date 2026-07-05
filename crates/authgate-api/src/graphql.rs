//! GraphQL schema: read-only admin queries over clients, breaker health, and
//! the JWK set.

use async_graphql::{Context, EmptySubscription, Object, Schema, SimpleObject};

use authgate_types::Client;

use crate::ApiContext;

/// The assembled admin schema.
pub type AdminSchema = Schema<QueryRoot, MutationRoot, EmptySubscription>;

/// Maximum query nesting depth.
pub const MAX_DEPTH: usize = 8;
/// Maximum query complexity.
pub const MAX_COMPLEXITY: usize = 256;

/// A registered OAuth client, projected for administration.
#[derive(SimpleObject)]
pub struct ClientView {
    /// The client identifier.
    pub id: String,
    /// `confidential` or `public`.
    pub client_type: String,
    /// Whether the client holds a secret.
    pub confidential: bool,
    /// The grant types the client may use.
    pub grant_types: Vec<String>,
    /// The maximal scope set (space-delimited).
    pub allowed_scopes: String,
    /// Registered redirect URIs.
    pub redirect_uris: Vec<String>,
}

impl From<Client> for ClientView {
    fn from(c: Client) -> Self {
        let client_type = if c.is_confidential() {
            "confidential"
        } else {
            "public"
        };
        Self {
            id: c.id.to_string(),
            client_type: client_type.to_string(),
            confidential: c.is_confidential(),
            grant_types: c
                .grant_types
                .iter()
                .map(|g| g.as_str().to_string())
                .collect(),
            allowed_scopes: c.allowed_scopes.to_string(),
            redirect_uris: c.redirect_uris.clone(),
        }
    }
}

/// A single JSON Web Key, projected for GraphQL.
#[derive(SimpleObject)]
pub struct JwkView {
    /// Key type.
    pub kty: String,
    /// Algorithm.
    pub alg: String,
    /// Key id.
    pub kid: String,
    /// Intended use.
    pub use_: String,
}

/// The root query.
#[derive(Default)]
pub struct QueryRoot;

#[Object]
impl QueryRoot {
    /// The API version string.
    async fn api_version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    /// The configured issuer URL.
    async fn issuer(&self, ctx: &Context<'_>) -> async_graphql::Result<String> {
        Ok(ctx
            .data_unchecked::<ApiContext>()
            .service
            .issuer()
            .to_string())
    }

    /// The current circuit-breaker state.
    async fn breaker_state(&self, ctx: &Context<'_>) -> String {
        ctx.data_unchecked::<ApiContext>()
            .service
            .breaker_state()
            .as_str()
            .to_string()
    }

    /// Lists registered clients (bounded by `limit`, default 50).
    async fn clients(
        &self,
        ctx: &Context<'_>,
        limit: Option<i32>,
    ) -> async_graphql::Result<Vec<ClientView>> {
        let limit = limit.unwrap_or(50).clamp(1, 500) as usize;
        let clients = ctx
            .data_unchecked::<ApiContext>()
            .service
            .list_clients(limit)
            .await
            .map_err(to_err)?;
        Ok(clients.into_iter().map(ClientView::from).collect())
    }

    /// The published signing keys.
    async fn jwks(&self, ctx: &Context<'_>) -> Vec<JwkView> {
        ctx.data_unchecked::<ApiContext>()
            .service
            .jwks()
            .keys
            .into_iter()
            .map(|k| JwkView {
                kty: k.kty,
                alg: k.alg,
                kid: k.kid,
                use_: k.use_,
            })
            .collect()
    }
}

/// The root mutation (revocation via the admin surface).
#[derive(Default)]
pub struct MutationRoot;

#[Object]
impl MutationRoot {
    /// Revokes a refresh token (RFC 7009). Returns `true` once accepted.
    async fn revoke_refresh_token(
        &self,
        ctx: &Context<'_>,
        token: String,
    ) -> async_graphql::Result<bool> {
        ctx.data_unchecked::<ApiContext>()
            .service
            .revoke(&token)
            .await
            .map_err(to_err)?;
        Ok(true)
    }
}

/// Builds the admin schema with depth/complexity guards and injected context.
#[must_use]
pub fn build_schema(ctx: ApiContext) -> AdminSchema {
    Schema::build(QueryRoot, MutationRoot, EmptySubscription)
        .limit_depth(MAX_DEPTH)
        .limit_complexity(MAX_COMPLEXITY)
        .data(ctx)
        .finish()
}

fn to_err<E: std::fmt::Display>(e: E) -> async_graphql::Error {
    async_graphql::Error::new(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use authgate_core::{PolicyConfig, Stores, TokenService, TokenServiceConfig};
    use authgate_infra::{
        MemoryAuthCodeStore, MemoryClientStore, MemoryRefreshStore, RsaSigner, SystemWallClock,
    };
    use authgate_resilience::{BreakerConfig, CircuitBreaker, SystemClock};
    use authgate_types::{Client, ClientId, ClientType, GrantType, ScopeSet};

    fn service() -> Arc<TokenService> {
        let client = Client {
            id: ClientId::new("svc").unwrap(),
            secret_hash: None,
            redirect_uris: vec!["https://app/cb".into()],
            allowed_scopes: ScopeSet::parse("read write").unwrap(),
            grant_types: vec![GrantType::ClientCredentials],
            client_type: ClientType::Public,
        };
        let clients = Arc::new(MemoryClientStore::new().with(client));
        let signer = Arc::new(
            RsaSigner::generate(2048, "k1", "https://authgate.local", "authgate-api").unwrap(),
        );
        let breaker = Arc::new(CircuitBreaker::new(
            BreakerConfig::default(),
            Arc::new(SystemClock),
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
            PolicyConfig::default(),
            TokenServiceConfig::default(),
        ))
    }

    #[tokio::test]
    async fn query_clients_and_meta() {
        let schema = build_schema(ApiContext::new(service()));
        let query = r"{ apiVersion breakerState issuer clients { id confidential allowedScopes } jwks { kty alg } }";
        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        assert_eq!(data["breakerState"], "closed");
        assert_eq!(data["clients"][0]["id"], "svc");
        assert_eq!(data["clients"][0]["allowedScopes"], "read write");
        assert_eq!(data["jwks"][0]["kty"], "RSA");
    }

    #[tokio::test]
    async fn revoke_mutation_succeeds() {
        let schema = build_schema(ApiContext::new(service()));
        let res = schema
            .execute(r#"mutation { revokeRefreshToken(token: "whatever") }"#)
            .await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        assert_eq!(res.data.into_json().unwrap()["revokeRefreshToken"], true);
    }
}
