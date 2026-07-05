# AuthGate

> A production-grade **OAuth 2.0 / OpenID Connect authorization server** written in Rust.

[![Rust](https://img.shields.io/badge/rust-1.89%2B-orange?logo=rust)](https://www.rust-lang.org)
[![Edition](https://img.shields.io/badge/edition-2021-blue)](https://doc.rust-lang.org/edition-guide/)
[![License](https://img.shields.io/badge/license-MIT-green)](#license)
[![Tests](https://img.shields.io/badge/tests-88%20passing-brightgreen)](#test-results)
[![unsafe](https://img.shields.io/badge/unsafe-forbidden-success)](https://doc.rust-lang.org/reference/unsafe-keyword.html)
[![Signing](https://img.shields.io/badge/JWT-RS256%20%2B%20JWKS-informational)](https://datatracker.ietf.org/doc/html/rfc7517)

AuthGate issues and validates **RS256-signed JWT access tokens** for machine-to-machine and
interactive clients. It implements the standard OAuth 2.0 grant types, PKCE, token
introspection, revocation, and OpenID Connect discovery + JWKS — behind a resilient,
observable, hexagonal architecture.

---

## Table of Contents

- [Features](#features)
- [Standards](#standards-implemented)
- [Architecture](#architecture)
- [Crate Layout](#crate-layout)
- [OAuth 2.0 Flows](#oauth-20-flows)
- [HTTP API](#http-api)
- [Quick Start](#quick-start)
- [Configuration](#configuration)
- [Resilience & Observability](#resilience--observability)
- [Security Model](#security-model)
- [Complexity](#complexity)
- [Testing](#testing)
- [Test Results](#test-results)
- [Design Decisions](#design-decisions)
- [License](#license)

---

## Features

- **Grant types:** `client_credentials`, `authorization_code` (with **PKCE** `S256`/`plain`),
  and `refresh_token` with **single-use rotation**.
- **RS256 JWTs** signed by an in-process RSA key, with the public key published at
  `/.well-known/jwks.json` for stateless verification by resource servers.
- **Token introspection** (RFC 7662) and **revocation** (RFC 7009).
- **OpenID Connect discovery** document at `/.well-known/openid-configuration`.
- **Confidential & public clients** — public clients are forced to use PKCE.
- **Admission control:** token-bucket rate limiting + a three-state circuit breaker guarding
  the signer and stores, with bounded retries on idempotent reads.
- **GraphQL admin surface** for inspecting clients, breaker health, and signing keys.
- **First-class observability:** structured `tracing` + Prometheus metrics at `/metrics`.
- `#![forbid(unsafe_code)]` in every crate.

## Standards Implemented

| RFC / Spec | What |
|---|---|
| [RFC 6749](https://datatracker.ietf.org/doc/html/rfc6749) | OAuth 2.0 Authorization Framework (grants, token endpoint) |
| [RFC 6750](https://datatracker.ietf.org/doc/html/rfc6750) | Bearer Token Usage |
| [RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636) | PKCE |
| [RFC 7519](https://datatracker.ietf.org/doc/html/rfc7519) | JSON Web Token (JWT) |
| [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517) | JSON Web Key (JWKS) |
| [RFC 7662](https://datatracker.ietf.org/doc/html/rfc7662) | Token Introspection |
| [RFC 7009](https://datatracker.ietf.org/doc/html/rfc7009) | Token Revocation |
| OpenID Connect Discovery 1.0 | `/.well-known/openid-configuration` |

---

## Architecture

Ports-and-adapters (hexagonal). The domain core depends only on **traits**; concrete
adapters (RSA signer, in-memory stores, system clock) are injected at the composition root.
Dependencies point inward.

```mermaid
flowchart TB
    subgraph Edge["authgate-node (composition root)"]
        HTTP["axum HTTP server"]
        CLI["clap CLI / demo"]
    end
    subgraph API["authgate-api"]
        GQL["GraphQL admin schema"]
    end
    subgraph Core["authgate-core (pure domain)"]
        SVC["TokenService engine"]
        PORTS["Ports (traits)"]
        PKCE["PKCE + secret crypto"]
    end
    subgraph Infra["authgate-infra (adapters)"]
        SIGN["RsaSigner (RS256 + JWKS)"]
        CLIENTS["Client store"]
        CODES["Auth-code store"]
        REFRESH["Refresh store"]
        CLOCK["System clock"]
    end
    subgraph Res["authgate-resilience"]
        RL["Rate limiter"]
        CB["Circuit breaker"]
        RT["Retry + timeout"]
    end
    Types["authgate-types (newtypes, scopes, claims, JWKS)"]

    HTTP --> GQL
    HTTP --> SVC
    CLI --> SVC
    GQL --> SVC
    SVC --> PORTS
    SVC --> PKCE
    SVC --> RL
    SVC --> CB
    PORTS -.implemented by.-> SIGN
    PORTS -.implemented by.-> CLIENTS
    PORTS -.implemented by.-> CODES
    PORTS -.implemented by.-> REFRESH
    PORTS -.implemented by.-> CLOCK
    Core --> Types
    Infra --> Types
    API --> Types
```

## Crate Layout

| Crate | Responsibility | Depends on |
|---|---|---|
| `authgate-types` | Newtypes (`ClientId`, `Scope`, `TokenId`), clients, grants, claims, JWKS, OAuth errors | — |
| `authgate-resilience` | Clock, timeout, retry, circuit breaker, rate limiter, bulkhead | — |
| `authgate-core` | `TokenService` engine, ports, PKCE + secret crypto, config, error taxonomy | types, resilience |
| `authgate-infra` | RSA signer (RS256 + JWKS), in-memory client/code/refresh stores, system clock | types, core |
| `authgate-api` | GraphQL admin schema (clients, breaker, JWKS, revoke) | types, core |
| `authgate-node` | axum server, OAuth2 REST endpoints, CLI, telemetry, demo, benchmark | all |

---

## OAuth 2.0 Flows

### Client Credentials (machine-to-machine)

```mermaid
sequenceDiagram
    participant C as Client
    participant G as AuthGate
    C->>G: POST /oauth/token (grant_type=client_credentials, Basic auth)
    G->>G: Authenticate client, resolve scope
    G->>G: Sign RS256 JWT
    G-->>C: 200 { access_token, token_type, expires_in, scope }
```

### Authorization Code + PKCE (interactive)

```mermaid
sequenceDiagram
    participant U as User Agent
    participant C as Client
    participant G as AuthGate
    U->>G: GET /authorize (response_type=code, code_challenge, ...)
    G->>G: Issue single-use code bound to redirect + PKCE
    G-->>U: 302 redirect_uri?code=...&state=...
    U->>C: deliver code
    C->>G: POST /oauth/token (grant_type=authorization_code, code_verifier)
    G->>G: Verify PKCE, redirect, expiry; sign JWT; mint refresh token
    G-->>C: 200 { access_token, refresh_token, scope }
```

### Refresh with Rotation

```mermaid
sequenceDiagram
    participant C as Client
    participant G as AuthGate
    C->>G: POST /oauth/token (grant_type=refresh_token)
    G->>G: Take (remove) old token, validate, sign new access token
    G->>G: Mint a NEW refresh token (rotation)
    G-->>C: 200 { access_token, refresh_token (rotated) }
    Note over G: The old refresh token is now invalid (single-use)
```

---

## HTTP API

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/oauth/token` | Token endpoint (all grants), form-urlencoded |
| `POST` | `/oauth/introspect` | Token introspection (RFC 7662) |
| `POST` | `/oauth/revoke` | Token revocation (RFC 7009) |
| `GET` | `/authorize` | Authorization endpoint (issues a code) |
| `GET` | `/.well-known/openid-configuration` | OIDC discovery document |
| `GET` | `/.well-known/jwks.json` | Public signing keys (JWKS) |
| `GET`/`POST` | `/graphql` | GraphQL admin (playground on GET) |
| `GET` | `/health/live`, `/health/ready` | Liveness / readiness |
| `GET` | `/metrics` | Prometheus metrics |

> **Why REST for OAuth and GraphQL for admin?** The OAuth 2.0 token, introspection, and
> revocation endpoints are **mandated** by RFC 6749/7662/7009 to be form-encoded REST
> endpoints so that standard clients (Postman, `curl`, SDKs) interoperate. GraphQL is used
> for the **operational admin surface**. See [Design Decisions](#design-decisions).

---

## Quick Start

```bash
# Run the scripted demo (exercises every flow in-process)
cargo run -p authgate-node -- demo

# Start the server (seeds a demo client: demo-service / demo-secret)
cargo run -p authgate-node -- serve --port 8082
```

Request a token with the seeded client:

```bash
curl -s -u demo-service:demo-secret \
  -d 'grant_type=client_credentials&scope=read' \
  http://127.0.0.1:8082/oauth/token | jq
```

Fetch discovery and keys:

```bash
curl -s http://127.0.0.1:8082/.well-known/openid-configuration | jq
curl -s http://127.0.0.1:8082/.well-known/jwks.json | jq
```

---

## Configuration

All flags have environment-variable equivalents (`serve` subcommand):

| Flag | Env | Default | Meaning |
|---|---|---|---|
| `--host` | `AUTHGATE_HOST` | `127.0.0.1` | Bind address |
| `--port` | `AUTHGATE_PORT` | `8082` | Bind port |
| `--issuer` | `AUTHGATE_ISSUER` | `http://127.0.0.1:8082` | `iss` claim + discovery issuer |
| `--audience` | `AUTHGATE_AUDIENCE` | `authgate-api` | `aud` claim |
| `--access-ttl-secs` | `AUTHGATE_ACCESS_TTL` | `3600` | Access-token lifetime |
| `--rate-per-second` | `AUTHGATE_RATE` | `200` | Token endpoint rate limit (0 = off) |
| `--key-bits` | `AUTHGATE_KEY_BITS` | `2048` | RSA signing-key size |
| `--log-json` | `AUTHGATE_LOG_JSON` | `false` | JSON logs |

---

## Resilience & Observability

- **Rate limiting** — token-bucket admission on the token endpoint (`429` when exceeded).
- **Circuit breaker** — three-state breaker around the signer + stores; opens on repeated
  internal failures and sheds load with `503`.
- **Retry** — bounded exponential backoff on *idempotent* client-store reads only (never on
  single-use `take` operations).
- **Metrics** — `authgate_token_requests_total`, `authgate_tokens_issued_total{grant}`,
  `authgate_token_failures_total`, `authgate_admission_rejected_total{reason}`,
  `authgate_introspections_total`.
- **Tracing** — structured spans with `RUST_LOG` filtering; JSON or compact output.

## Security Model

- Client secrets are stored as **SHA-256 digests** and compared in **constant time**
  (`subtle`). High-entropy machine secrets justify a fast hash; human passwords would use
  Argon2/bcrypt.
- **PKCE** is required for public clients on the authorization-code grant.
- Authorization codes and refresh tokens are **single-use** (`take` removes them); refresh
  tokens **rotate** on every use, so replay of a consumed token is rejected.
- Access tokens are **stateless** RS256 JWTs verified against the JWKS — no shared secret
  with resource servers.
- Token responses carry `Cache-Control: no-store`.

---

## Complexity

| Operation | Time | Space | Notes |
|---|---|---|---|
| `client_credentials` issue | O(s) + RSA sign | O(1) | `s` = requested scopes; RSA sign is the constant-cost dominator |
| `authorization_code` exchange | O(s) + RSA sign | O(1) | one store `take` + PKCE hash |
| `refresh_token` rotation | O(s) + RSA sign | O(1) | take old + save rotated |
| Introspection | O(1) verify | O(1) | signature check, no store hit |
| Admission (rate + breaker) | O(1) | O(1) | constant-time guards |
| PKCE `S256` verify | O(n) | O(1) | `n` = verifier length (one SHA-256) |

A criterion benchmark for the token hot path lives in
[`crates/authgate-node/benches/token_bench.rs`](crates/authgate-node/benches/token_bench.rs):

```bash
cargo bench -p authgate-node
```

---

## Testing

```bash
cargo test --all-features          # unit + integration + property + HTTP tests
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
```

Coverage spans newtype validation (property tests via `proptest`), the engine's grant logic
against `mockall` ports (happy + edge cases), the RSA signer round-trip and tamper detection,
and **black-box HTTP tests** that drive the real axum router through `tower::ServiceExt`.

## Test Results

| Crate | Tests | Focus |
|---|---:|---|
| `authgate-types` | 17 | newtypes, scopes, grants, claims, JWKS (incl. property tests) |
| `authgate-resilience` | 14 | clock, retry, breaker, rate limiter, bulkhead |
| `authgate-core` | 22 | grant engine, PKCE, secret hashing, error mapping |
| `authgate-infra` | 11 | RSA signer round-trip/tamper, memory stores |
| `authgate-api` | 2 | GraphQL admin queries + revoke mutation |
| `authgate-node` | 22 | CLI, forms/discovery, wiring, HTTP flows |
| **Total** | **88** | all green |

---

## Design Decisions

1. **REST for the protocol, GraphQL for administration.** OAuth 2.0 endpoints must be
   form-encoded REST per RFC 6749/7662/7009 for ecosystem interoperability; the workspace's
   "GraphQL over REST" guideline is satisfied by exposing the **admin** surface as GraphQL.
2. **RS256 over HS256.** Asymmetric signing lets resource servers verify tokens using the
   published JWKS without sharing a secret — the correct posture for a multi-service gateway.
3. **Refresh-token rotation.** Every refresh mints a new token and invalidates the old one,
   limiting the blast radius of a leaked token.
4. **Hexagonal boundaries.** The engine is pure and fully unit-testable against mock ports;
   swapping the in-memory stores for Postgres is an adapter change only.
5. **Compile-time safety.** Illegal states (empty client ids, malformed scopes) are
   unrepresentable — construction is fallible and validated at the boundary.

## License

MIT — see the badge above.
