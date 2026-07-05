//! Infrastructure adapters for AuthGate: in-memory client/code/refresh stores,
//! the system wall clock, and an RSA (RS256) JWT signer with JWKS publication.

#![forbid(unsafe_code)]

pub mod clock;
pub mod codes;
pub mod refresh;
pub mod registry;
pub mod signer;

pub use clock::SystemWallClock;
pub use codes::MemoryAuthCodeStore;
pub use refresh::MemoryRefreshStore;
pub use registry::MemoryClientStore;
pub use signer::RsaSigner;
