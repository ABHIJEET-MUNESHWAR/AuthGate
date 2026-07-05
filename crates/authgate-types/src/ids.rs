//! Validated identifiers.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::InvalidInput;

/// Maximum length of a client id.
pub const MAX_CLIENT_ID_LEN: usize = 128;

/// A validated OAuth client identifier: non-empty, `<= 128` chars, printable
/// ASCII without whitespace.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ClientId(String);

impl ClientId {
    /// Validates and constructs a client id.
    ///
    /// # Errors
    /// Returns [`InvalidInput`] if empty, too long, or containing whitespace or
    /// non-printable characters.
    pub fn new(raw: impl Into<String>) -> Result<Self, InvalidInput> {
        let raw = raw.into();
        if raw.is_empty() {
            return Err(InvalidInput::Empty { field: "client_id" });
        }
        if raw.len() > MAX_CLIENT_ID_LEN {
            return Err(InvalidInput::TooLong {
                field: "client_id",
                max: MAX_CLIENT_ID_LEN,
            });
        }
        if !raw
            .chars()
            .all(|c| c.is_ascii_graphic() && c != '"' && c != '\\')
        {
            return Err(InvalidInput::Illegal { field: "client_id" });
        }
        Ok(Self(raw))
    }

    /// The id as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for ClientId {
    type Error = InvalidInput;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ClientId> for String {
    fn from(value: ClientId) -> Self {
        value.0
    }
}

impl FromStr for ClientId {
    type Err = InvalidInput;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// Generates a transparent UUID newtype.
macro_rules! uuid_id {
    ($(#[$meta:meta])* $name:ident, $kind:literal) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            /// A fresh random identifier.
            #[must_use]
            pub fn new() -> Self {
                Self(Uuid::new_v4())
            }

            /// The underlying UUID.
            #[must_use]
            pub const fn as_uuid(&self) -> Uuid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }

        impl FromStr for $name {
            type Err = InvalidInput;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(s)
                    .map(Self)
                    .map_err(|_| InvalidInput::InvalidId { kind: $kind })
            }
        }
    };
}

uuid_id!(
    /// A unique token identifier (the JWT `jti`).
    TokenId,
    "token"
);
uuid_id!(
    /// The subject (resource owner) of a token.
    SubjectId,
    "subject"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_id_validation() {
        assert!(ClientId::new("svc-orders").is_ok());
        assert!(ClientId::new("").is_err());
        assert!(ClientId::new("has space").is_err());
        assert!(ClientId::new("quote\"me").is_err());
        assert!(ClientId::new("x".repeat(129)).is_err());
    }

    #[test]
    fn token_id_roundtrips() {
        let id = TokenId::new();
        assert_eq!(id.to_string().parse::<TokenId>().unwrap(), id);
        assert!("nope".parse::<SubjectId>().is_err());
    }
}
