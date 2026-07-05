//! Binary entrypoint.

#![forbid(unsafe_code)]

use anyhow::Result;
use clap::Parser;

use authgate_node::config::Cli;

#[tokio::main]
async fn main() -> Result<()> {
    let _ = dotenvy::dotenv();
    let cli = Cli::parse();
    authgate_node::run(cli).await
}
