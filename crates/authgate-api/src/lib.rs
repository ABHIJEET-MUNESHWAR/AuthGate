//! The GraphQL administration surface for AuthGate.
//!
//! OAuth 2.0 protocol endpoints (token, introspection, revocation, discovery,
//! JWKS) are exposed as spec-mandated REST endpoints by the node crate. This
//! crate provides a GraphQL API for *operational administration* — inspecting
//! registered clients, breaker health, and the published signing keys.

#![forbid(unsafe_code)]

pub mod graphql;

use std::sync::Arc;

use authgate_core::TokenService;

pub use graphql::{build_schema, AdminSchema, MutationRoot, QueryRoot};

/// Shared context injected into GraphQL resolvers.
#[derive(Clone)]
pub struct ApiContext {
    /// The token service.
    pub service: Arc<TokenService>,
}

impl ApiContext {
    /// Creates a new context.
    #[must_use]
    pub fn new(service: Arc<TokenService>) -> Self {
        Self { service }
    }
}
