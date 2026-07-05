//! Command-line interface and server configuration.

use std::time::Duration;

use clap::{Args, Parser, Subcommand};

/// AuthGate — an OAuth2 / OIDC authorization server.
#[derive(Debug, Parser)]
#[command(name = "authgate", version, about)]
pub struct Cli {
    /// Emit logs as JSON (default: compact human-readable).
    #[arg(long, global = true, env = "AUTHGATE_LOG_JSON")]
    pub log_json: bool,

    /// The command to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the HTTP server.
    Serve(ServeArgs),
    /// Run a scripted end-to-end demonstration of every OAuth2 flow.
    Demo,
}

/// Arguments for the `serve` command.
#[derive(Debug, Clone, Args)]
pub struct ServeArgs {
    /// Bind address.
    #[arg(long, env = "AUTHGATE_HOST", default_value = "127.0.0.1")]
    pub host: String,

    /// Bind port.
    #[arg(long, env = "AUTHGATE_PORT", default_value_t = 8082)]
    pub port: u16,

    /// The issuer URL advertised in discovery and the `iss` claim.
    #[arg(long, env = "AUTHGATE_ISSUER", default_value = "http://127.0.0.1:8082")]
    pub issuer: String,

    /// The default audience (`aud` claim).
    #[arg(long, env = "AUTHGATE_AUDIENCE", default_value = "authgate-api")]
    pub audience: String,

    /// Access-token lifetime in seconds.
    #[arg(long, env = "AUTHGATE_ACCESS_TTL", default_value_t = 3600)]
    pub access_ttl_secs: u64,

    /// Maximum token requests admitted per second (0 disables limiting).
    #[arg(long, env = "AUTHGATE_RATE", default_value_t = 200)]
    pub rate_per_second: u32,

    /// RSA key size in bits for the generated signing key.
    #[arg(long, env = "AUTHGATE_KEY_BITS", default_value_t = 2048)]
    pub key_bits: usize,

    /// Seed a demonstration client (`demo-service`) at startup.
    #[arg(long, env = "AUTHGATE_SEED_DEMO", default_value_t = true)]
    pub seed_demo: bool,
}

impl ServeArgs {
    /// The access-token TTL as a [`Duration`].
    #[must_use]
    pub fn access_ttl(&self) -> Duration {
        Duration::from_secs(self.access_ttl_secs)
    }
}

impl Default for ServeArgs {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: 8082,
            issuer: "http://127.0.0.1:8082".into(),
            audience: "authgate-api".into(),
            access_ttl_secs: 3600,
            rate_per_second: 200,
            key_bits: 2048,
            seed_demo: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_serve() {
        let cli = Cli::parse_from(["authgate", "serve", "--port", "9000"]);
        match cli.command {
            Command::Serve(a) => {
                assert_eq!(a.port, 9000);
                assert_eq!(a.access_ttl(), Duration::from_secs(3600));
            }
            Command::Demo => panic!("expected serve"),
        }
    }

    #[test]
    fn parses_demo() {
        let cli = Cli::parse_from(["authgate", "demo"]);
        assert!(matches!(cli.command, Command::Demo));
    }

    #[test]
    fn defaults_are_sane() {
        let a = ServeArgs::default();
        assert_eq!(a.port, 8082);
        assert_eq!(a.key_bits, 2048);
    }
}
