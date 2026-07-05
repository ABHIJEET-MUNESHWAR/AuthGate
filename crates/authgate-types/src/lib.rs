//! Domain types for AuthGate: identifiers, clients, scopes, grants, tokens, and
//! RFC-6749 error codes. Pure data — no I/O, no crypto, no frameworks.

#![forbid(unsafe_code)]

pub mod client;
pub mod error;
pub mod grant;
pub mod ids;
pub mod jwks;
pub mod scope;
pub mod token;

pub use client::{Client, ClientType, GrantType};
pub use error::{InvalidInput, OAuthError};
pub use grant::{AuthorizationCode, PkceChallenge, PkceMethod, TokenGrant};
pub use ids::{ClientId, SubjectId, TokenId};
pub use jwks::{Jwk, Jwks};
pub use scope::{Scope, ScopeSet};
pub use token::{AccessClaims, IntrospectionResponse, TokenResponse, TokenType};
