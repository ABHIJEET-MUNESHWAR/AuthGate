//! The token-service engine: OAuth 2.0 grant processing, authorization-code
//! issuance, introspection, and revocation, wrapped in admission control
//! (rate limiting) and a circuit breaker.

use std::sync::Arc;

use chrono::Duration as ChronoDuration;

use authgate_resilience::{CircuitBreaker, CircuitState, RateLimiter, RetryPolicy};
use authgate_types::{
    AccessClaims, AuthorizationCode, Client, ClientId, IntrospectionResponse, Jwks, OAuthError,
    PkceChallenge, ScopeSet, SubjectId, TokenGrant, TokenResponse, TokenType,
};

use crate::config::{PolicyConfig, TokenServiceConfig};
use crate::error::CoreError;
use crate::model::RefreshRecord;
use crate::ports::{AuthCodeStore, ClientStore, RefreshTokenStore, TokenSigner, WallClock};
use crate::{pkce, secret};

/// Entropy (in bytes) for opaque authorization codes and refresh tokens.
const OPAQUE_BYTES: usize = 32;

/// The three persistence ports the token service depends on, bundled to keep
/// the constructor's interface small and cohesive.
#[derive(Clone)]
pub struct Stores {
    /// Registered clients.
    pub clients: Arc<dyn ClientStore>,
    /// Single-use authorization codes.
    pub codes: Arc<dyn AuthCodeStore>,
    /// Refresh tokens.
    pub refresh: Arc<dyn RefreshTokenStore>,
}

impl Stores {
    /// Bundles the three stores.
    #[must_use]
    pub fn new(
        clients: Arc<dyn ClientStore>,
        codes: Arc<dyn AuthCodeStore>,
        refresh: Arc<dyn RefreshTokenStore>,
    ) -> Self {
        Self {
            clients,
            codes,
            refresh,
        }
    }
}

/// Orchestrates OAuth 2.0 token issuance across the injected ports.
pub struct TokenService {
    clients: Arc<dyn ClientStore>,
    codes: Arc<dyn AuthCodeStore>,
    refresh: Arc<dyn RefreshTokenStore>,
    signer: Arc<dyn TokenSigner>,
    clock: Arc<dyn WallClock>,
    breaker: Arc<CircuitBreaker>,
    limiter: Option<RateLimiter>,
    retry: RetryPolicy,
    config: TokenServiceConfig,
}

impl TokenService {
    /// Assembles a token service from its ports and policy.
    #[must_use]
    pub fn new(
        stores: Stores,
        signer: Arc<dyn TokenSigner>,
        clock: Arc<dyn WallClock>,
        breaker: Arc<CircuitBreaker>,
        policy: PolicyConfig,
        config: TokenServiceConfig,
    ) -> Self {
        let limiter =
            (policy.rate_per_second > 0).then(|| RateLimiter::per_second(policy.rate_per_second));
        Self {
            clients: stores.clients,
            codes: stores.codes,
            refresh: stores.refresh,
            signer,
            clock,
            breaker,
            limiter,
            retry: policy.retry,
            config,
        }
    }

    /// The public JWK set.
    #[must_use]
    pub fn jwks(&self) -> Jwks {
        self.signer.jwks()
    }

    /// The current circuit-breaker state (for health reporting).
    #[must_use]
    pub fn breaker_state(&self) -> CircuitState {
        self.breaker.state()
    }

    /// The configured issuer URL.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.config.issuer
    }

    /// Lists registered clients (admin surface).
    ///
    /// # Errors
    /// Returns [`CoreError`] if the store is unavailable.
    pub async fn list_clients(&self, limit: usize) -> Result<Vec<Client>, CoreError> {
        Ok(self.clients.list(limit).await?)
    }

    /// Processes an RFC 6749 token request.
    ///
    /// # Errors
    /// Returns [`CoreError`] carrying the appropriate OAuth error, or an
    /// admission rejection when rate-limited or the breaker is open.
    pub async fn issue_token(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        grant: TokenGrant,
    ) -> Result<TokenResponse, CoreError> {
        metrics::counter!("authgate_token_requests_total").increment(1);
        self.admit()?;

        let result = self.dispatch(client_id, client_secret, grant).await;

        match &result {
            Ok(_) => self.breaker.record_success(),
            Err(e) if e.is_admission_rejection() => {}
            Err(CoreError::Internal(_)) => self.breaker.record_failure(),
            Err(_) => self.breaker.record_success(),
        }
        if result.is_err() {
            metrics::counter!("authgate_token_failures_total").increment(1);
        }
        result
    }

    /// Admission control: rate limit then circuit breaker.
    fn admit(&self) -> Result<(), CoreError> {
        if let Some(limiter) = &self.limiter {
            if limiter.try_acquire().is_err() {
                metrics::counter!("authgate_admission_rejected_total", "reason" => "rate")
                    .increment(1);
                return Err(CoreError::RateLimited);
            }
        }
        if self.breaker.acquire().is_err() {
            metrics::counter!("authgate_admission_rejected_total", "reason" => "breaker")
                .increment(1);
            return Err(CoreError::BreakerOpen);
        }
        Ok(())
    }

    async fn dispatch(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        grant: TokenGrant,
    ) -> Result<TokenResponse, CoreError> {
        let client = self.authenticate(client_id, client_secret, &grant).await?;
        match grant {
            TokenGrant::ClientCredentials { scope } => {
                self.grant_client_credentials(&client, scope).await
            }
            TokenGrant::AuthorizationCode {
                code,
                redirect_uri,
                code_verifier,
            } => {
                self.grant_authorization_code(
                    &client,
                    &code,
                    &redirect_uri,
                    code_verifier.as_deref(),
                )
                .await
            }
            TokenGrant::RefreshToken {
                refresh_token,
                scope,
            } => self.grant_refresh(&client, &refresh_token, scope).await,
        }
    }

    /// Authenticates the client and checks it may use the requested grant.
    async fn authenticate(
        &self,
        client_id: &str,
        secret_arg: Option<&str>,
        grant: &TokenGrant,
    ) -> Result<Client, CoreError> {
        let cid = ClientId::new(client_id)
            .map_err(|_| OAuthError::InvalidClient("unknown client".into()))?;
        let client = self
            .load_client(&cid)
            .await?
            .ok_or_else(|| OAuthError::InvalidClient("unknown client".into()))?;

        if client.is_confidential() {
            let provided = secret_arg.ok_or_else(|| {
                OAuthError::InvalidClient("client authentication required".into())
            })?;
            let hash = client.secret_hash.as_deref().ok_or_else(|| {
                CoreError::Internal("confidential client has no secret hash".into())
            })?;
            if !secret::verify_secret(provided, hash) {
                return Err(OAuthError::InvalidClient("invalid client credentials".into()).into());
            }
        }

        let wanted = match grant {
            TokenGrant::ClientCredentials { .. } => authgate_types::GrantType::ClientCredentials,
            TokenGrant::AuthorizationCode { .. } => authgate_types::GrantType::AuthorizationCode,
            TokenGrant::RefreshToken { .. } => authgate_types::GrantType::RefreshToken,
        };
        if !client.allows_grant(wanted) {
            return Err(OAuthError::UnauthorizedClient(format!(
                "client may not use {}",
                wanted.as_str()
            ))
            .into());
        }
        Ok(client)
    }

    /// Loads a client with a bounded retry on transient store failures (read is
    /// idempotent, so retrying is safe).
    async fn load_client(&self, id: &ClientId) -> Result<Option<Client>, CoreError> {
        let mut attempt = 0;
        loop {
            match self.clients.get(id).await {
                Ok(found) => return Ok(found),
                Err(e) if e.is_retryable() && attempt + 1 < self.retry.max_attempts => {
                    let backoff = self.retry.backoff_for(attempt);
                    attempt += 1;
                    tokio::time::sleep(backoff).await;
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    async fn grant_client_credentials(
        &self,
        client: &Client,
        requested: ScopeSet,
    ) -> Result<TokenResponse, CoreError> {
        let granted = self.resolve_scope(client, requested)?;
        // For machine-to-machine the subject is the client itself.
        let claims = self.build_claims(client, &client.id.to_string(), &granted);
        let access = self.sign(&claims)?;
        metrics::counter!("authgate_tokens_issued_total", "grant" => "client_credentials")
            .increment(1);
        Ok(self.token_response(access, granted, None))
    }

    async fn grant_authorization_code(
        &self,
        client: &Client,
        code: &str,
        redirect_uri: &str,
        verifier: Option<&str>,
    ) -> Result<TokenResponse, CoreError> {
        let stored = self
            .codes
            .take(code)
            .await?
            .ok_or_else(|| OAuthError::InvalidGrant("unknown authorization code".into()))?;

        let now = self.clock.now();
        if stored.client_id != client.id {
            return Err(OAuthError::InvalidGrant("code issued to another client".into()).into());
        }
        if stored.is_expired(now) {
            return Err(OAuthError::InvalidGrant("authorization code expired".into()).into());
        }
        if stored.redirect_uri != redirect_uri {
            return Err(OAuthError::InvalidGrant("redirect_uri mismatch".into()).into());
        }
        self.check_pkce(client, stored.pkce.as_ref(), verifier)?;

        let subject = stored.subject.to_string();
        let granted = stored.scope.clone();
        let claims = self.build_claims(client, &subject, &granted);
        let access = self.sign(&claims)?;

        let refresh = if self.config.issue_refresh_tokens
            && client.allows_grant(authgate_types::GrantType::RefreshToken)
        {
            Some(self.mint_refresh(client, stored.subject, &granted).await?)
        } else {
            None
        };

        metrics::counter!("authgate_tokens_issued_total", "grant" => "authorization_code")
            .increment(1);
        Ok(self.token_response(access, granted, refresh))
    }

    async fn grant_refresh(
        &self,
        client: &Client,
        refresh_token: &str,
        requested: Option<ScopeSet>,
    ) -> Result<TokenResponse, CoreError> {
        let record = self
            .refresh
            .take(refresh_token)
            .await?
            .ok_or_else(|| OAuthError::InvalidGrant("unknown refresh token".into()))?;

        let now = self.clock.now();
        if record.client_id != client.id {
            return Err(
                OAuthError::InvalidGrant("refresh token issued to another client".into()).into(),
            );
        }
        if record.is_expired(now) {
            return Err(OAuthError::InvalidGrant("refresh token expired".into()).into());
        }

        let granted = match requested {
            Some(req) if !req.is_empty() => {
                if !record.scope.covers(&req) {
                    return Err(OAuthError::InvalidScope(
                        "requested scope exceeds the refresh token's grant".into(),
                    )
                    .into());
                }
                req
            }
            _ => record.scope.clone(),
        };

        let claims = self.build_claims(client, &record.subject.to_string(), &granted);
        let access = self.sign(&claims)?;
        // Rotate: mint a new refresh token carrying the original (maximal) scope.
        let rotated = self
            .mint_refresh(client, record.subject, &record.scope)
            .await?;

        metrics::counter!("authgate_tokens_issued_total", "grant" => "refresh_token").increment(1);
        Ok(self.token_response(access, granted, Some(rotated)))
    }

    /// Issues an authorization code for the authorization endpoint. Returns the
    /// opaque code value to place in the redirect.
    ///
    /// # Errors
    /// Returns [`CoreError`] if the client/redirect/scope are invalid or the
    /// store is unavailable.
    pub async fn authorize(
        &self,
        client_id: &str,
        redirect_uri: &str,
        requested: ScopeSet,
        subject: SubjectId,
        pkce: Option<PkceChallenge>,
    ) -> Result<String, CoreError> {
        let cid = ClientId::new(client_id)
            .map_err(|_| OAuthError::InvalidRequest("invalid client_id".into()))?;
        let client = self
            .load_client(&cid)
            .await?
            .ok_or_else(|| OAuthError::InvalidRequest("unknown client".into()))?;

        if !client.allows_grant(authgate_types::GrantType::AuthorizationCode) {
            return Err(OAuthError::UnauthorizedClient(
                "client may not use authorization_code".into(),
            )
            .into());
        }
        if !client.allows_redirect(redirect_uri) {
            return Err(OAuthError::InvalidRequest("unregistered redirect_uri".into()).into());
        }
        if !client.is_confidential() && pkce.is_none() {
            return Err(
                OAuthError::InvalidRequest("PKCE is required for public clients".into()).into(),
            );
        }
        let granted = self.resolve_scope(&client, requested)?;

        let now = self.clock.now();
        let code = secret::generate_opaque(OPAQUE_BYTES);
        let record = AuthorizationCode {
            code: code.clone(),
            client_id: client.id.clone(),
            redirect_uri: redirect_uri.to_string(),
            scope: granted,
            subject,
            pkce,
            expires_at: now + self.ttl(self.config.auth_code_ttl),
        };
        self.codes.save(record).await?;
        Ok(code)
    }

    /// Introspects a token (RFC 7662). Invalid, expired, or unknown tokens
    /// yield `{ "active": false }` rather than an error.
    #[must_use]
    pub fn introspect(&self, token: &str) -> IntrospectionResponse {
        metrics::counter!("authgate_introspections_total").increment(1);
        match self.signer.verify(token) {
            Ok(claims) => {
                if claims.exp <= self.clock.now().timestamp() {
                    IntrospectionResponse::inactive()
                } else {
                    IntrospectionResponse::active(&claims)
                }
            }
            Err(_) => IntrospectionResponse::inactive(),
        }
    }

    /// Revokes a refresh token (RFC 7009). Access tokens are stateless JWTs and
    /// are not tracked; the call still succeeds per the RFC's guidance.
    ///
    /// # Errors
    /// Returns [`CoreError`] only if the store fails unexpectedly.
    pub async fn revoke(&self, token: &str) -> Result<(), CoreError> {
        self.refresh.revoke(token).await?;
        Ok(())
    }

    // ---- helpers ------------------------------------------------------------

    fn check_pkce(
        &self,
        client: &Client,
        challenge: Option<&PkceChallenge>,
        verifier: Option<&str>,
    ) -> Result<(), CoreError> {
        match (challenge, verifier) {
            (Some(challenge), Some(verifier)) => {
                if pkce::verify(challenge, verifier) {
                    Ok(())
                } else {
                    Err(OAuthError::InvalidGrant("PKCE verification failed".into()).into())
                }
            }
            (Some(_), None) => {
                Err(OAuthError::InvalidGrant("code_verifier required".into()).into())
            }
            (None, _) => {
                if client.is_confidential() {
                    Ok(())
                } else {
                    Err(OAuthError::InvalidGrant("PKCE required for public clients".into()).into())
                }
            }
        }
    }

    fn resolve_scope(&self, client: &Client, requested: ScopeSet) -> Result<ScopeSet, CoreError> {
        if requested.is_empty() {
            return Ok(client.allowed_scopes.clone());
        }
        if !client.allowed_scopes.covers(&requested) {
            return Err(OAuthError::InvalidScope(
                "requested scope exceeds the client's grant".into(),
            )
            .into());
        }
        Ok(requested)
    }

    async fn mint_refresh(
        &self,
        client: &Client,
        subject: SubjectId,
        scope: &ScopeSet,
    ) -> Result<String, CoreError> {
        let token = secret::generate_opaque(OPAQUE_BYTES);
        let record = RefreshRecord {
            token: token.clone(),
            client_id: client.id.clone(),
            subject,
            scope: scope.clone(),
            expires_at: self.clock.now() + self.ttl(self.config.refresh_ttl),
        };
        self.refresh.save(record).await?;
        Ok(token)
    }

    fn build_claims(&self, client: &Client, subject: &str, scope: &ScopeSet) -> AccessClaims {
        let now = self.clock.now();
        let iat = now.timestamp();
        let exp = (now + self.ttl(self.config.access_ttl)).timestamp();
        AccessClaims {
            iss: self.config.issuer.clone(),
            sub: subject.to_string(),
            aud: self.config.audience.clone(),
            exp,
            iat,
            nbf: iat,
            jti: authgate_types::TokenId::new().to_string(),
            scope: scope.to_string(),
            client_id: client.id.to_string(),
        }
    }

    fn sign(&self, claims: &AccessClaims) -> Result<String, CoreError> {
        self.signer
            .sign(claims)
            .map_err(|e| CoreError::Internal(e.to_string()))
    }

    fn token_response(
        &self,
        access: String,
        granted: ScopeSet,
        refresh: Option<String>,
    ) -> TokenResponse {
        TokenResponse {
            access_token: access,
            token_type: TokenType::Bearer,
            expires_in: self.config.access_ttl_secs(),
            scope: Some(granted.to_string()),
            refresh_token: refresh,
        }
    }

    fn ttl(&self, d: std::time::Duration) -> ChronoDuration {
        ChronoDuration::from_std(d).unwrap_or_else(|_| ChronoDuration::seconds(3600))
    }
}

impl std::fmt::Debug for TokenService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenService")
            .field("issuer", &self.config.issuer)
            .field("breaker", &self.breaker.state())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::{
        MockAuthCodeStore, MockClientStore, MockRefreshTokenStore, MockTokenSigner, MockWallClock,
    };
    use authgate_resilience::BreakerConfig;
    use authgate_types::{ClientType, GrantType};
    use chrono::{TimeZone, Utc};
    use std::sync::Arc;

    fn fixed_now() -> chrono::DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000, 0).unwrap()
    }

    fn confidential_client() -> Client {
        Client {
            id: ClientId::new("svc").unwrap(),
            secret_hash: Some(secret::hash_secret("topsecret")),
            redirect_uris: vec!["https://app/cb".into()],
            allowed_scopes: ScopeSet::parse("read write").unwrap(),
            grant_types: vec![
                GrantType::ClientCredentials,
                GrantType::AuthorizationCode,
                GrantType::RefreshToken,
            ],
            client_type: ClientType::Confidential,
        }
    }

    struct Harness {
        clients: MockClientStore,
        codes: MockAuthCodeStore,
        refresh: MockRefreshTokenStore,
        signer: MockTokenSigner,
        clock: MockWallClock,
    }

    impl Harness {
        fn new() -> Self {
            let mut clock = MockWallClock::new();
            clock.expect_now().returning(fixed_now);
            Self {
                clients: MockClientStore::new(),
                codes: MockAuthCodeStore::new(),
                refresh: MockRefreshTokenStore::new(),
                signer: MockTokenSigner::new(),
                clock,
            }
        }

        fn build(self) -> TokenService {
            let breaker = Arc::new(CircuitBreaker::new(
                BreakerConfig::default(),
                Arc::new(authgate_resilience::SystemClock),
            ));
            TokenService::new(
                Stores::new(
                    Arc::new(self.clients),
                    Arc::new(self.codes),
                    Arc::new(self.refresh),
                ),
                Arc::new(self.signer),
                Arc::new(self.clock),
                breaker,
                PolicyConfig::default(),
                TokenServiceConfig::default(),
            )
        }
    }

    #[tokio::test]
    async fn client_credentials_happy_path() {
        let mut h = Harness::new();
        h.clients
            .expect_get()
            .returning(|_| Ok(Some(confidential_client())));
        h.signer
            .expect_sign()
            .returning(|_| Ok("signed.jwt.token".to_string()));
        let svc = h.build();

        let resp = svc
            .issue_token(
                "svc",
                Some("topsecret"),
                TokenGrant::ClientCredentials {
                    scope: ScopeSet::new(),
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.access_token, "signed.jwt.token");
        assert_eq!(resp.scope.as_deref(), Some("read write"));
        assert!(resp.refresh_token.is_none());
    }

    #[tokio::test]
    async fn wrong_secret_is_invalid_client() {
        let mut h = Harness::new();
        h.clients
            .expect_get()
            .returning(|_| Ok(Some(confidential_client())));
        let svc = h.build();

        let err = svc
            .issue_token(
                "svc",
                Some("wrong"),
                TokenGrant::ClientCredentials {
                    scope: ScopeSet::new(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "invalid_client");
    }

    #[tokio::test]
    async fn unknown_client_is_invalid_client() {
        let mut h = Harness::new();
        h.clients.expect_get().returning(|_| Ok(None));
        let svc = h.build();
        let err = svc
            .issue_token(
                "ghost",
                Some("x"),
                TokenGrant::ClientCredentials {
                    scope: ScopeSet::new(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "invalid_client");
    }

    #[tokio::test]
    async fn scope_exceeding_grant_is_rejected() {
        let mut h = Harness::new();
        h.clients
            .expect_get()
            .returning(|_| Ok(Some(confidential_client())));
        let svc = h.build();
        let err = svc
            .issue_token(
                "svc",
                Some("topsecret"),
                TokenGrant::ClientCredentials {
                    scope: ScopeSet::parse("admin").unwrap(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "invalid_scope");
    }

    #[tokio::test]
    async fn grant_not_allowed_is_unauthorized_client() {
        let mut h = Harness::new();
        h.clients.expect_get().returning(|_| {
            let mut c = confidential_client();
            c.grant_types = vec![GrantType::AuthorizationCode];
            Ok(Some(c))
        });
        let svc = h.build();
        let err = svc
            .issue_token(
                "svc",
                Some("topsecret"),
                TokenGrant::ClientCredentials {
                    scope: ScopeSet::new(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "unauthorized_client");
    }

    #[tokio::test]
    async fn authorization_code_happy_path_issues_refresh() {
        let mut h = Harness::new();
        h.clients
            .expect_get()
            .returning(|_| Ok(Some(confidential_client())));
        let subject = SubjectId::new();
        h.codes.expect_take().returning(move |_| {
            Ok(Some(AuthorizationCode {
                code: "the-code".into(),
                client_id: ClientId::new("svc").unwrap(),
                redirect_uri: "https://app/cb".into(),
                scope: ScopeSet::parse("read").unwrap(),
                subject,
                pkce: None,
                expires_at: fixed_now() + ChronoDuration::seconds(30),
            }))
        });
        h.signer
            .expect_sign()
            .returning(|_| Ok("access.jwt".to_string()));
        h.refresh.expect_save().returning(|_| Ok(()));
        let svc = h.build();

        let resp = svc
            .issue_token(
                "svc",
                Some("topsecret"),
                TokenGrant::AuthorizationCode {
                    code: "the-code".into(),
                    redirect_uri: "https://app/cb".into(),
                    code_verifier: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.access_token, "access.jwt");
        assert!(resp.refresh_token.is_some());
        assert_eq!(resp.scope.as_deref(), Some("read"));
    }

    #[tokio::test]
    async fn authorization_code_redirect_mismatch_is_invalid_grant() {
        let mut h = Harness::new();
        h.clients
            .expect_get()
            .returning(|_| Ok(Some(confidential_client())));
        let subject = SubjectId::new();
        h.codes.expect_take().returning(move |_| {
            Ok(Some(AuthorizationCode {
                code: "the-code".into(),
                client_id: ClientId::new("svc").unwrap(),
                redirect_uri: "https://app/cb".into(),
                scope: ScopeSet::parse("read").unwrap(),
                subject,
                pkce: None,
                expires_at: fixed_now() + ChronoDuration::seconds(30),
            }))
        });
        let svc = h.build();
        let err = svc
            .issue_token(
                "svc",
                Some("topsecret"),
                TokenGrant::AuthorizationCode {
                    code: "the-code".into(),
                    redirect_uri: "https://evil/cb".into(),
                    code_verifier: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "invalid_grant");
    }

    #[tokio::test]
    async fn pkce_required_for_public_client() {
        let mut h = Harness::new();
        h.clients.expect_get().returning(|_| {
            let mut c = confidential_client();
            c.client_type = ClientType::Public;
            c.secret_hash = None;
            Ok(Some(c))
        });
        let subject = SubjectId::new();
        h.codes.expect_take().returning(move |_| {
            Ok(Some(AuthorizationCode {
                code: "the-code".into(),
                client_id: ClientId::new("svc").unwrap(),
                redirect_uri: "https://app/cb".into(),
                scope: ScopeSet::parse("read").unwrap(),
                subject,
                pkce: None,
                expires_at: fixed_now() + ChronoDuration::seconds(30),
            }))
        });
        let svc = h.build();
        let err = svc
            .issue_token(
                "svc",
                None,
                TokenGrant::AuthorizationCode {
                    code: "the-code".into(),
                    redirect_uri: "https://app/cb".into(),
                    code_verifier: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "invalid_grant");
    }

    #[tokio::test]
    async fn refresh_rotation_happy_path() {
        let mut h = Harness::new();
        h.clients
            .expect_get()
            .returning(|_| Ok(Some(confidential_client())));
        let subject = SubjectId::new();
        h.refresh.expect_take().returning(move |_| {
            Ok(Some(RefreshRecord {
                token: "old-refresh".into(),
                client_id: ClientId::new("svc").unwrap(),
                subject,
                scope: ScopeSet::parse("read write").unwrap(),
                expires_at: fixed_now() + ChronoDuration::days(1),
            }))
        });
        h.refresh.expect_save().returning(|_| Ok(()));
        h.signer
            .expect_sign()
            .returning(|_| Ok("new.access".to_string()));
        let svc = h.build();
        let resp = svc
            .issue_token(
                "svc",
                Some("topsecret"),
                TokenGrant::RefreshToken {
                    refresh_token: "old-refresh".into(),
                    scope: Some(ScopeSet::parse("read").unwrap()),
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.access_token, "new.access");
        assert_eq!(resp.scope.as_deref(), Some("read"));
        assert!(resp.refresh_token.is_some());
    }

    #[tokio::test]
    async fn introspect_active_and_inactive() {
        let mut h = Harness::new();
        let good = AccessClaims {
            iss: "https://authgate.local".into(),
            sub: "user".into(),
            aud: "authgate-api".into(),
            exp: fixed_now().timestamp() + 100,
            iat: fixed_now().timestamp(),
            nbf: fixed_now().timestamp(),
            jti: "j".into(),
            scope: "read".into(),
            client_id: "svc".into(),
        };
        h.signer.expect_verify().returning(move |tok| {
            if tok == "good" {
                Ok(good.clone())
            } else {
                Err(crate::error::PortError::Crypto("bad".into()))
            }
        });
        let svc = h.build();
        assert!(svc.introspect("good").active);
        assert!(!svc.introspect("bad").active);
    }

    #[tokio::test]
    async fn authorize_issues_code() {
        let mut h = Harness::new();
        h.clients
            .expect_get()
            .returning(|_| Ok(Some(confidential_client())));
        h.codes.expect_save().returning(|_| Ok(()));
        let svc = h.build();
        let code = svc
            .authorize(
                "svc",
                "https://app/cb",
                ScopeSet::parse("read").unwrap(),
                SubjectId::new(),
                None,
            )
            .await
            .unwrap();
        assert!(!code.is_empty());
    }

    #[tokio::test]
    async fn authorize_rejects_unregistered_redirect() {
        let mut h = Harness::new();
        h.clients
            .expect_get()
            .returning(|_| Ok(Some(confidential_client())));
        let svc = h.build();
        let err = svc
            .authorize(
                "svc",
                "https://evil/cb",
                ScopeSet::new(),
                SubjectId::new(),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "invalid_request");
    }

    #[tokio::test]
    async fn revoke_delegates_to_store() {
        let mut h = Harness::new();
        h.refresh
            .expect_revoke()
            .withf(|t| t == "kill-me")
            .returning(|_| Ok(()));
        let svc = h.build();
        assert!(svc.revoke("kill-me").await.is_ok());
    }
}
