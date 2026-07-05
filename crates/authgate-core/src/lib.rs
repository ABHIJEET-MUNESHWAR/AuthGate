//! Core domain logic for AuthGate: the token-service engine, ports, crypto
//! helpers (PKCE + secret hashing), configuration, and error taxonomy.
//!
//! This crate is pure application logic. All I/O — key material, client and
//! token storage — is expressed through the traits in [`ports`] and supplied by
//! adapter crates.

#![forbid(unsafe_code)]

pub mod config;
pub mod engine;
pub mod error;
pub mod model;
pub mod pkce;
pub mod ports;
pub mod secret;

pub use config::{PolicyConfig, TokenServiceConfig};
pub use engine::{Stores, TokenService};
pub use error::{CoreError, PortError};
pub use model::RefreshRecord;
pub use ports::{AuthCodeStore, ClientStore, RefreshTokenStore, TokenSigner, WallClock};
