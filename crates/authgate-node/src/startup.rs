//! The HTTP server: OAuth 2.0 REST endpoints, OIDC discovery, JWKS, the GraphQL
//! admin surface, health, and metrics.

use anyhow::{Context as _, Result};
use async_graphql::http::{playground_source, GraphQLPlaygroundConfig};
use async_graphql_axum::{GraphQLRequest, GraphQLResponse};
use axum::{
    extract::{Form, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use std::sync::Arc;
use tokio::net::TcpListener;
use tower_http::trace::TraceLayer;
use tracing::info;

use authgate_api::{build_schema, AdminSchema, ApiContext};
use authgate_core::{CoreError, TokenService};
use authgate_types::{OAuthError, ScopeSet, SubjectId};

use crate::config::ServeArgs;
use crate::oauth::{
    discovery_document, error_body, extract_client_auth, parse_grant, parse_pkce, AuthorizeQuery,
    IntrospectForm, RevokeForm, TokenForm,
};
use crate::service::{self, build_service};
use crate::telemetry;

/// Shared axum state.
#[derive(Clone)]
struct AppState {
    service: Arc<TokenService>,
    schema: AdminSchema,
    metrics: metrics_exporter_prometheus::PrometheusHandle,
    issuer: String,
}

/// Starts the server and blocks until shutdown.
///
/// # Errors
/// Fails if telemetry, key generation, or the listener cannot be initialized.
pub async fn serve(args: ServeArgs, log_json: bool) -> Result<()> {
    telemetry::init_tracing(log_json);
    let metrics = telemetry::install_recorder();
    let built = build_service(&args)?;
    if built.demo_seeded {
        info!(
            client_id = service::DEMO_CLIENT_ID,
            "seeded demonstration client"
        );
    }
    let schema = build_schema(ApiContext::new(built.service.clone()));
    let state = AppState {
        service: built.service,
        schema,
        metrics,
        issuer: args.issuer.clone(),
    };

    let addr = format!("{}:{}", args.host, args.port);
    let listener = TcpListener::bind(&addr)
        .await
        .with_context(|| format!("failed to bind {addr}"))?;
    info!(%addr, "AuthGate listening — token at /oauth/token, admin at /graphql");

    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("server error")?;
    Ok(())
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/oauth/token", post(token_handler))
        .route("/oauth/introspect", post(introspect_handler))
        .route("/oauth/revoke", post(revoke_handler))
        .route("/authorize", get(authorize_handler))
        .route("/.well-known/openid-configuration", get(discovery_handler))
        .route("/.well-known/jwks.json", get(jwks_handler))
        .route("/graphql", get(playground).post(graphql_handler))
        .route("/health/live", get(|| async { "ok" }))
        .route("/health/ready", get(|| async { "ready" }))
        .route("/metrics", get(metrics_handler))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

fn oauth_error(err: &CoreError) -> Response {
    let (status, body) = error_body(err);
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
    (status, Json(body)).into_response()
}

async fn token_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let auth = extract_client_auth(&headers, form.client_id.clone(), form.client_secret.clone());
    let Some(client_id) = auth.client_id.clone() else {
        return oauth_error(
            &OAuthError::InvalidClient("client authentication required".into()).into(),
        );
    };
    let grant = match parse_grant(&form) {
        Ok(g) => g,
        Err(e) => return oauth_error(&e.into()),
    };
    match state
        .service
        .issue_token(&client_id, auth.client_secret.as_deref(), grant)
        .await
    {
        Ok(resp) => (
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::PRAGMA, "no-cache"),
            ],
            Json(resp),
        )
            .into_response(),
        Err(e) => oauth_error(&e),
    }
}

async fn introspect_handler(
    State(state): State<AppState>,
    Form(form): Form<IntrospectForm>,
) -> Response {
    let resp = state.service.introspect(&form.token);
    ([(header::CACHE_CONTROL, "no-store")], Json(resp)).into_response()
}

async fn revoke_handler(State(state): State<AppState>, Form(form): Form<RevokeForm>) -> StatusCode {
    // RFC 7009: the endpoint returns 200 regardless of whether the token was
    // found, to avoid leaking token validity.
    let _ = state.service.revoke(&form.token).await;
    StatusCode::OK
}

async fn authorize_handler(
    State(state): State<AppState>,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    if query.response_type != "code" {
        return oauth_error(
            &OAuthError::InvalidRequest("response_type must be 'code'".into()).into(),
        );
    }
    let scope = match ScopeSet::parse(query.scope.as_deref().unwrap_or("")) {
        Ok(s) => s,
        Err(e) => return oauth_error(&OAuthError::InvalidScope(e.to_string()).into()),
    };
    let pkce = match parse_pkce(&query) {
        Ok(p) => p,
        Err(e) => return oauth_error(&e.into()),
    };
    // NOTE: user authentication/consent is out of scope for this gateway demo;
    // each authorization represents a freshly authenticated subject.
    let subject = SubjectId::new();

    match state
        .service
        .authorize(&query.client_id, &query.redirect_uri, scope, subject, pkce)
        .await
    {
        Ok(code) => {
            let mut pairs: Vec<(&str, String)> = vec![("code", code)];
            if let Some(state_param) = &query.state {
                pairs.push(("state", state_param.clone()));
            }
            let qs = serde_urlencoded::to_string(&pairs).unwrap_or_default();
            Redirect::to(&format!("{}?{}", query.redirect_uri, qs)).into_response()
        }
        Err(e) => oauth_error(&e),
    }
}

async fn discovery_handler(State(state): State<AppState>) -> Response {
    Json(discovery_document(&state.issuer)).into_response()
}

async fn jwks_handler(State(state): State<AppState>) -> Response {
    Json(state.service.jwks()).into_response()
}

async fn graphql_handler(State(state): State<AppState>, req: GraphQLRequest) -> GraphQLResponse {
    state.schema.execute(req.into_inner()).await.into()
}

async fn playground() -> impl IntoResponse {
    Html(playground_source(GraphQLPlaygroundConfig::new("/graphql")))
}

async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
    (StatusCode::OK, state.metrics.render())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    info!("shutdown signal received");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use tower::ServiceExt;

    fn test_state() -> AppState {
        let args = ServeArgs {
            key_bits: 2048,
            ..ServeArgs::default()
        };
        let built = build_service(&args).unwrap();
        let schema = build_schema(ApiContext::new(built.service.clone()));
        AppState {
            service: built.service,
            schema,
            metrics: telemetry::build_recorder(),
            issuer: args.issuer,
        }
    }

    async fn body_json(resp: Response) -> serde_json::Value {
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    }

    #[tokio::test]
    async fn discovery_endpoint_returns_metadata() {
        let app = router(test_state());
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = body_json(resp).await;
        assert_eq!(json["issuer"], "http://127.0.0.1:8082");
        assert_eq!(json["id_token_signing_alg_values_supported"][0], "RS256");
    }

    #[tokio::test]
    async fn jwks_endpoint_publishes_key() {
        let app = router(test_state());
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/.well-known/jwks.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = body_json(resp).await;
        assert_eq!(json["keys"][0]["kty"], "RSA");
    }

    #[tokio::test]
    async fn client_credentials_flow_over_http() {
        let app = router(test_state());
        let basic = STANDARD.encode(format!(
            "{}:{}",
            service::DEMO_CLIENT_ID,
            service::DEMO_CLIENT_SECRET
        ));
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("grant_type=client_credentials&scope=read"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = body_json(resp).await;
        assert_eq!(json["token_type"], "Bearer");
        assert_eq!(json["scope"], "read");
        assert!(json["access_token"].as_str().unwrap().contains('.'));
    }

    #[tokio::test]
    async fn bad_secret_yields_invalid_client() {
        let app = router(test_state());
        let basic = STANDARD.encode(format!("{}:wrong", service::DEMO_CLIENT_ID));
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/token")
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("grant_type=client_credentials"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = body_json(resp).await;
        assert_eq!(json["error"], "invalid_client");
    }

    #[tokio::test]
    async fn revoke_always_returns_ok() {
        let app = router(test_state());
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/revoke")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("token=anything"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}
