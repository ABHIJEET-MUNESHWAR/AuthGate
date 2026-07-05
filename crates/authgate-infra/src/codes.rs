//! In-memory single-use authorization-code store.

use async_trait::async_trait;
use parking_lot::Mutex;
use std::collections::HashMap;

use authgate_core::error::PortError;
use authgate_core::ports::AuthCodeStore;
use authgate_types::AuthorizationCode;

/// A thread-safe in-memory [`AuthCodeStore`] with single-use `take` semantics.
#[derive(Debug, Default)]
pub struct MemoryAuthCodeStore {
    codes: Mutex<HashMap<String, AuthorizationCode>>,
}

impl MemoryAuthCodeStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of outstanding codes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.codes.lock().len()
    }

    /// Whether there are no outstanding codes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.codes.lock().is_empty()
    }
}

#[async_trait]
impl AuthCodeStore for MemoryAuthCodeStore {
    async fn save(&self, code: AuthorizationCode) -> Result<(), PortError> {
        self.codes.lock().insert(code.code.clone(), code);
        Ok(())
    }

    async fn take(&self, code: &str) -> Result<Option<AuthorizationCode>, PortError> {
        Ok(self.codes.lock().remove(code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use authgate_types::{ClientId, ScopeSet, SubjectId};
    use chrono::Utc;

    fn code(value: &str) -> AuthorizationCode {
        AuthorizationCode {
            code: value.into(),
            client_id: ClientId::new("svc").unwrap(),
            redirect_uri: "https://app/cb".into(),
            scope: ScopeSet::parse("read").unwrap(),
            subject: SubjectId::new(),
            pkce: None,
            expires_at: Utc::now(),
        }
    }

    #[tokio::test]
    async fn take_is_single_use() {
        let store = MemoryAuthCodeStore::new();
        store.save(code("c1")).await.unwrap();
        assert_eq!(store.len(), 1);
        assert!(store.take("c1").await.unwrap().is_some());
        assert!(store.take("c1").await.unwrap().is_none());
        assert!(store.is_empty());
    }
}
