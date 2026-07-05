//! OAuth scopes and scope sets.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::InvalidInput;

/// Maximum length of a single scope token.
pub const MAX_SCOPE_LEN: usize = 64;

/// A single validated scope token (RFC 6749 §3.3: `%x21 / %x23-5B / %x5D-7E`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Scope(String);

impl Scope {
    /// Validates and constructs a scope token.
    ///
    /// # Errors
    /// Returns [`InvalidInput`] if empty, too long, or containing illegal bytes.
    pub fn new(raw: impl Into<String>) -> Result<Self, InvalidInput> {
        let raw = raw.into();
        if raw.is_empty() {
            return Err(InvalidInput::Empty { field: "scope" });
        }
        if raw.len() > MAX_SCOPE_LEN {
            return Err(InvalidInput::TooLong {
                field: "scope",
                max: MAX_SCOPE_LEN,
            });
        }
        if !raw.bytes().all(is_scope_byte) {
            return Err(InvalidInput::Illegal { field: "scope" });
        }
        Ok(Self(raw))
    }

    /// The scope as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_scope_byte(b: u8) -> bool {
    b == 0x21 || (0x23..=0x5B).contains(&b) || (0x5D..=0x7E).contains(&b)
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Scope {
    type Error = InvalidInput;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Scope> for String {
    fn from(value: Scope) -> Self {
        value.0
    }
}

/// An unordered set of scopes, serialized as a space-delimited string.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeSet(BTreeSet<Scope>);

impl ScopeSet {
    /// An empty set.
    #[must_use]
    pub fn new() -> Self {
        Self(BTreeSet::new())
    }

    /// Parses a space-delimited scope string (empty string -> empty set).
    ///
    /// # Errors
    /// Returns [`InvalidInput`] if any token is invalid.
    pub fn parse(raw: &str) -> Result<Self, InvalidInput> {
        let mut set = BTreeSet::new();
        for token in raw.split_whitespace() {
            set.insert(Scope::new(token)?);
        }
        Ok(Self(set))
    }

    /// Inserts a scope.
    pub fn insert(&mut self, scope: Scope) {
        self.0.insert(scope);
    }

    /// Whether the set contains a scope by name.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.0.iter().any(|s| s.as_str() == name)
    }

    /// Whether `self` is a superset of `other` (i.e. grants everything in it).
    #[must_use]
    pub fn covers(&self, other: &ScopeSet) -> bool {
        other.0.is_subset(&self.0)
    }

    /// The intersection of two sets.
    #[must_use]
    pub fn intersect(&self, other: &ScopeSet) -> ScopeSet {
        Self(self.0.intersection(&other.0).cloned().collect())
    }

    /// Whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The number of scopes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl fmt::Display for ScopeSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let joined = self
            .0
            .iter()
            .map(Scope::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        f.write_str(&joined)
    }
}

impl Serialize for ScopeSet {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ScopeSet {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        ScopeSet::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn parse_and_display_roundtrip() {
        let set = ScopeSet::parse("read write admin").unwrap();
        assert_eq!(set.len(), 3);
        assert!(set.contains("write"));
        // BTreeSet orders alphabetically.
        assert_eq!(set.to_string(), "admin read write");
    }

    #[test]
    fn covers_and_intersect() {
        let granted = ScopeSet::parse("read write").unwrap();
        let requested = ScopeSet::parse("read").unwrap();
        assert!(granted.covers(&requested));
        assert!(!requested.covers(&granted));
        assert_eq!(granted.intersect(&requested).to_string(), "read");
    }

    #[test]
    fn empty_parses_to_empty() {
        assert!(ScopeSet::parse("   ").unwrap().is_empty());
    }

    proptest! {
        #[test]
        fn valid_scopes_parse(tokens in prop::collection::vec("[a-z_]{1,10}", 0..5)) {
            let joined = tokens.join(" ");
            let set = ScopeSet::parse(&joined).unwrap();
            for t in &tokens {
                prop_assert!(set.contains(t));
            }
        }
    }
}
