//! In-memory refresh-token store with rotation and revocation.

use async_trait::async_trait;
use parking_lot::Mutex;
use std::collections::HashMap;

use authgate_core::error::PortError;
use authgate_core::model::RefreshRecord;
use authgate_core::ports::RefreshTokenStore;

/// A thread-safe in-memory [`RefreshTokenStore`].
#[derive(Debug, Default)]
pub struct MemoryRefreshStore {
    tokens: Mutex<HashMap<String, RefreshRecord>>,
}

impl MemoryRefreshStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of live refresh tokens.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tokens.lock().len()
    }

    /// Whether there are no live refresh tokens.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tokens.lock().is_empty()
    }
}

#[async_trait]
impl RefreshTokenStore for MemoryRefreshStore {
    async fn save(&self, record: RefreshRecord) -> Result<(), PortError> {
        self.tokens.lock().insert(record.token.clone(), record);
        Ok(())
    }

    async fn take(&self, token: &str) -> Result<Option<RefreshRecord>, PortError> {
        Ok(self.tokens.lock().remove(token))
    }

    async fn revoke(&self, token: &str) -> Result<(), PortError> {
        self.tokens.lock().remove(token);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use authgate_types::{ClientId, ScopeSet, SubjectId};
    use chrono::Utc;

    fn record(token: &str) -> RefreshRecord {
        RefreshRecord {
            token: token.into(),
            client_id: ClientId::new("svc").unwrap(),
            subject: SubjectId::new(),
            scope: ScopeSet::parse("read").unwrap(),
            expires_at: Utc::now(),
        }
    }

    #[tokio::test]
    async fn take_rotates_and_revoke_removes() {
        let store = MemoryRefreshStore::new();
        store.save(record("r1")).await.unwrap();
        store.save(record("r2")).await.unwrap();
        assert_eq!(store.len(), 2);
        assert!(store.take("r1").await.unwrap().is_some());
        assert!(store.take("r1").await.unwrap().is_none());
        store.revoke("r2").await.unwrap();
        assert!(store.is_empty());
        // Revoking a missing token is a no-op.
        assert!(store.revoke("ghost").await.is_ok());
    }
}
