//! Ports: the abstract boundaries the token service depends on. Adapter crates
//! provide concrete implementations (in-memory, Postgres, RSA signer, system
//! clock).

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use authgate_types::{AccessClaims, AuthorizationCode, Client, ClientId, Jwks};

use crate::error::PortError;
use crate::model::RefreshRecord;

/// Read access to registered clients.
#[async_trait]
pub trait ClientStore: Send + Sync {
    /// Fetches a client by id, or `None` if unknown.
    async fn get(&self, id: &ClientId) -> Result<Option<Client>, PortError>;

    /// Lists up to `limit` registered clients (admin surface).
    async fn list(&self, limit: usize) -> Result<Vec<Client>, PortError>;
}

/// Single-use storage for authorization codes.
#[async_trait]
pub trait AuthCodeStore: Send + Sync {
    /// Persists a freshly issued code.
    async fn save(&self, code: AuthorizationCode) -> Result<(), PortError>;

    /// Atomically removes and returns a code by value (single-use semantics).
    async fn take(&self, code: &str) -> Result<Option<AuthorizationCode>, PortError>;
}

/// Storage for refresh tokens with rotation and revocation.
#[async_trait]
pub trait RefreshTokenStore: Send + Sync {
    /// Persists a refresh record.
    async fn save(&self, record: RefreshRecord) -> Result<(), PortError>;

    /// Atomically removes and returns a record by token (rotation semantics).
    async fn take(&self, token: &str) -> Result<Option<RefreshRecord>, PortError>;

    /// Revokes a token if present (idempotent).
    async fn revoke(&self, token: &str) -> Result<(), PortError>;
}

/// Signs and verifies JWT access tokens and publishes its public key set.
///
/// Verification and signing are CPU-bound and synchronous.
pub trait TokenSigner: Send + Sync {
    /// Signs claims into a compact JWS string.
    fn sign(&self, claims: &AccessClaims) -> Result<String, PortError>;

    /// Verifies a token's signature and standard claims, returning the payload.
    fn verify(&self, token: &str) -> Result<AccessClaims, PortError>;

    /// The public JWK set for `/.well-known/jwks.json`.
    fn jwks(&self) -> Jwks;

    /// The key id (`kid`) used in signatures.
    fn key_id(&self) -> String;
}

/// An injectable wall clock (real or manual for tests).
pub trait WallClock: Send + Sync {
    /// The current instant.
    fn now(&self) -> DateTime<Utc>;
}

#[cfg(test)]
pub(crate) use mocks::{
    MockAuthCodeStore, MockClientStore, MockRefreshTokenStore, MockTokenSigner, MockWallClock,
};

#[cfg(test)]
mod mocks {
    use super::*;
    use mockall::mock;

    mock! {
        pub ClientStore {}
        #[async_trait]
        impl ClientStore for ClientStore {
            async fn get(&self, id: &ClientId) -> Result<Option<Client>, PortError>;
            async fn list(&self, limit: usize) -> Result<Vec<Client>, PortError>;
        }
    }

    mock! {
        pub AuthCodeStore {}
        #[async_trait]
        impl AuthCodeStore for AuthCodeStore {
            async fn save(&self, code: AuthorizationCode) -> Result<(), PortError>;
            async fn take(&self, code: &str) -> Result<Option<AuthorizationCode>, PortError>;
        }
    }

    mock! {
        pub RefreshTokenStore {}
        #[async_trait]
        impl RefreshTokenStore for RefreshTokenStore {
            async fn save(&self, record: RefreshRecord) -> Result<(), PortError>;
            async fn take(&self, token: &str) -> Result<Option<RefreshRecord>, PortError>;
            async fn revoke(&self, token: &str) -> Result<(), PortError>;
        }
    }

    mock! {
        pub TokenSigner {}
        impl TokenSigner for TokenSigner {
            fn sign(&self, claims: &AccessClaims) -> Result<String, PortError>;
            fn verify(&self, token: &str) -> Result<AccessClaims, PortError>;
            fn jwks(&self) -> Jwks;
            fn key_id(&self) -> String;
        }
    }

    mock! {
        pub WallClock {}
        impl WallClock for WallClock {
            fn now(&self) -> DateTime<Utc>;
        }
    }
}
