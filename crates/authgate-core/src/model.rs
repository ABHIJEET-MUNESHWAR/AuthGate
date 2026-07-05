//! Internal records persisted by the token service (not wire types).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use authgate_types::{ClientId, ScopeSet, SubjectId};

/// A persisted refresh-token grant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshRecord {
    /// The opaque refresh-token value (the lookup key).
    pub token: String,
    /// The client the token belongs to.
    pub client_id: ClientId,
    /// The subject the token authorizes.
    pub subject: SubjectId,
    /// The scopes the token may mint.
    pub scope: ScopeSet,
    /// Expiry.
    pub expires_at: DateTime<Utc>,
}

impl RefreshRecord {
    /// Whether the record is expired at `now`.
    #[must_use]
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn expiry_check() {
        let rec = RefreshRecord {
            token: "r".into(),
            client_id: ClientId::new("svc").unwrap(),
            subject: SubjectId::new(),
            scope: ScopeSet::new(),
            expires_at: Utc::now() + Duration::seconds(10),
        };
        assert!(!rec.is_expired(Utc::now()));
    }
}
