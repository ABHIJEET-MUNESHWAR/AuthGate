//! Composition root for AuthGate: CLI, telemetry, service wiring, the HTTP
//! server (OAuth2 REST + OIDC discovery + JWKS + GraphQL admin), and a demo.

#![forbid(unsafe_code)]

pub mod config;
pub mod demo;
pub mod oauth;
pub mod service;
pub mod startup;
pub mod telemetry;

use anyhow::Result;

use crate::config::{Cli, Command};

/// Dispatches a parsed CLI.
///
/// # Errors
/// Propagates startup, server, or demo failures.
pub async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Serve(args) => startup::serve(args, cli.log_json).await,
        Command::Demo => demo::run_demo(cli.log_json).await,
    }
}
