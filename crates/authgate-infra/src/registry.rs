//! An in-memory client registry (for local/dev deployments and tests).

use async_trait::async_trait;
use parking_lot::RwLock;

use authgate_core::error::PortError;
use authgate_core::ports::ClientStore;
use authgate_types::{Client, ClientId};

/// A thread-safe in-memory [`ClientStore`].
#[derive(Debug, Default)]
pub struct MemoryClientStore {
    clients: RwLock<Vec<Client>>,
}

impl MemoryClientStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder-style registration of a client.
    #[must_use]
    pub fn with(self, client: Client) -> Self {
        self.clients.write().push(client);
        self
    }

    /// Registers or replaces a client by id.
    pub fn upsert(&self, client: Client) {
        let mut guard = self.clients.write();
        if let Some(slot) = guard.iter_mut().find(|c| c.id == client.id) {
            *slot = client;
        } else {
            guard.push(client);
        }
    }

    /// The number of registered clients.
    #[must_use]
    pub fn len(&self) -> usize {
        self.clients.read().len()
    }

    /// Whether the store is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.clients.read().is_empty()
    }
}

#[async_trait]
impl ClientStore for MemoryClientStore {
    async fn get(&self, id: &ClientId) -> Result<Option<Client>, PortError> {
        Ok(self.clients.read().iter().find(|c| &c.id == id).cloned())
    }

    async fn list(&self, limit: usize) -> Result<Vec<Client>, PortError> {
        Ok(self.clients.read().iter().take(limit).cloned().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use authgate_types::{ClientType, GrantType, ScopeSet};

    fn client(id: &str) -> Client {
        Client {
            id: ClientId::new(id).unwrap(),
            secret_hash: None,
            redirect_uris: vec![],
            allowed_scopes: ScopeSet::parse("read").unwrap(),
            grant_types: vec![GrantType::ClientCredentials],
            client_type: ClientType::Public,
        }
    }

    #[tokio::test]
    async fn register_and_fetch() {
        let store = MemoryClientStore::new().with(client("a"));
        assert_eq!(store.len(), 1);
        assert!(!store.is_empty());
        let got = store.get(&ClientId::new("a").unwrap()).await.unwrap();
        assert!(got.is_some());
        let missing = store.get(&ClientId::new("z").unwrap()).await.unwrap();
        assert!(missing.is_none());
    }

    #[tokio::test]
    async fn upsert_replaces() {
        let store = MemoryClientStore::new().with(client("a"));
        let mut updated = client("a");
        updated.allowed_scopes = ScopeSet::parse("read write").unwrap();
        store.upsert(updated);
        assert_eq!(store.len(), 1);
        let got = store
            .get(&ClientId::new("a").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(got.allowed_scopes.contains("write"));
    }

    #[tokio::test]
    async fn list_respects_limit() {
        let store = MemoryClientStore::new()
            .with(client("a"))
            .with(client("b"))
            .with(client("c"));
        assert_eq!(store.list(2).await.unwrap().len(), 2);
    }
}
