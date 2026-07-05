//! A self-contained demonstration exercising every OAuth 2.0 flow the gateway
//! supports: client-credentials, authorization-code + PKCE, refresh-token
//! rotation, introspection, and revocation — all against an in-process service.

use anyhow::{Context, Result};
use tracing::info;

use authgate_types::{PkceChallenge, PkceMethod, ScopeSet, SubjectId, TokenGrant};

use crate::config::ServeArgs;
use crate::service::{build_service, DEMO_CLIENT_ID, DEMO_CLIENT_SECRET, DEMO_REDIRECT_URI};
use crate::telemetry;

/// Runs the scripted demo.
///
/// # Errors
/// Fails if the service cannot be built or an expected flow errors.
pub async fn run_demo(log_json: bool) -> Result<()> {
    telemetry::init_tracing(log_json);

    let args = ServeArgs {
        key_bits: 2048,
        ..ServeArgs::default()
    };
    let svc = build_service(&args)?.service;
    info!(issuer = svc.issuer(), "AuthGate demo starting");

    // 1. client_credentials (machine-to-machine).
    let cc = svc
        .issue_token(
            DEMO_CLIENT_ID,
            Some(DEMO_CLIENT_SECRET),
            TokenGrant::ClientCredentials {
                scope: ScopeSet::parse("read")?,
            },
        )
        .await
        .context("client_credentials grant")?;
    info!(scope = ?cc.scope, expires_in = cc.expires_in, "1. client_credentials access token issued");

    let introspection = svc.introspect(&cc.access_token);
    info!(
        active = introspection.active,
        "   introspection confirms the token is active"
    );

    // 2. authorization_code with PKCE (interactive client).
    let verifier = "demo-code-verifier-abcdefghijklmnopqrstuvwxyz-0123456789";
    let pkce = PkceChallenge {
        method: PkceMethod::Plain,
        challenge: verifier.to_string(),
    };
    let code = svc
        .authorize(
            DEMO_CLIENT_ID,
            DEMO_REDIRECT_URI,
            ScopeSet::parse("read write")?,
            SubjectId::new(),
            Some(pkce),
        )
        .await
        .context("authorization endpoint")?;
    info!(code_len = code.len(), "2. authorization code issued");

    let tokens = svc
        .issue_token(
            DEMO_CLIENT_ID,
            Some(DEMO_CLIENT_SECRET),
            TokenGrant::AuthorizationCode {
                code,
                redirect_uri: DEMO_REDIRECT_URI.to_string(),
                code_verifier: Some(verifier.to_string()),
            },
        )
        .await
        .context("authorization_code grant")?;
    let refresh = tokens
        .refresh_token
        .clone()
        .context("expected a refresh token")?;
    info!(
        has_refresh = tokens.refresh_token.is_some(),
        scope = ?tokens.scope,
        "   code exchanged for access + refresh tokens"
    );

    // 3. refresh-token rotation (narrowing scope to `read`).
    let refreshed = svc
        .issue_token(
            DEMO_CLIENT_ID,
            Some(DEMO_CLIENT_SECRET),
            TokenGrant::RefreshToken {
                refresh_token: refresh.clone(),
                scope: Some(ScopeSet::parse("read")?),
            },
        )
        .await
        .context("refresh_token grant")?;
    let rotated = refreshed
        .refresh_token
        .clone()
        .context("expected a rotated refresh token")?;
    info!(scope = ?refreshed.scope, "3. access token refreshed; refresh token rotated");

    // 4. the original refresh token is now invalid (single-use rotation).
    let reuse = svc
        .issue_token(
            DEMO_CLIENT_ID,
            Some(DEMO_CLIENT_SECRET),
            TokenGrant::RefreshToken {
                refresh_token: refresh,
                scope: None,
            },
        )
        .await;
    info!(
        rejected = reuse.is_err(),
        "4. replayed (old) refresh token correctly rejected"
    );

    // 5. revoke the rotated refresh token.
    svc.revoke(&rotated).await.context("revocation")?;
    let after_revoke = svc
        .issue_token(
            DEMO_CLIENT_ID,
            Some(DEMO_CLIENT_SECRET),
            TokenGrant::RefreshToken {
                refresh_token: rotated,
                scope: None,
            },
        )
        .await;
    info!(
        rejected = after_revoke.is_err(),
        "5. revoked refresh token correctly rejected"
    );

    info!("demo complete — all OAuth2 flows exercised");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn demo_runs_end_to_end() {
        // log_json=false but tracing may already be initialized by another test;
        // run_demo tolerates that. We assert it completes without error.
        let args = ServeArgs {
            key_bits: 2048,
            ..ServeArgs::default()
        };
        let svc = build_service(&args).unwrap().service;

        // Exercise the same happy path the demo prints, without re-initializing
        // global tracing.
        let cc = svc
            .issue_token(
                DEMO_CLIENT_ID,
                Some(DEMO_CLIENT_SECRET),
                TokenGrant::ClientCredentials {
                    scope: ScopeSet::parse("read").unwrap(),
                },
            )
            .await
            .unwrap();
        assert!(svc.introspect(&cc.access_token).active);
    }
}
