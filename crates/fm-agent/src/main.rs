//! fm-agent
//!
//! ```text
//! fm-agent enroll --server <host:port> --token <token> [--config-dir <dir>]
//! ```

use std::path::PathBuf;

use anyhow::{Context, bail};
use fm_agent::config::DEFAULT_CONFIG_DIR;
use fm_agent::enroll::{EnrollOptions, enroll};
use fm_proto::{EnrollToken, Hostname};
use tracing_subscriber::EnvFilter;

const USAGE: &str =
    "usage: fm-agent enroll --server <host:port> --token <token> [--config-dir <dir>]";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("enroll") => run_enroll(&args[1..]).await,
        Some("--version") => {
            println!(
                "fm-agent {} (protocol v{})",
                env!("CARGO_PKG_VERSION"),
                fm_proto::PROTO_VERSION
            );
            Ok(())
        }
        // Chạy service (kết nối, heartbeat) làm ở bước 1.3.
        _ => bail!(USAGE),
    }
}

async fn run_enroll(args: &[String]) -> anyhow::Result<()> {
    let mut server = None;
    let mut token = None;
    let mut config_dir = PathBuf::from(DEFAULT_CONFIG_DIR);
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = it
            .next()
            .with_context(|| format!("{flag} needs a value\n{USAGE}"))?;
        match flag.as_str() {
            "--server" => server = Some(value.clone()),
            "--token" => token = Some(value.parse::<EnrollToken>().context("invalid --token")?),
            "--config-dir" => config_dir = PathBuf::from(value),
            _ => bail!("unknown option {flag}\n{USAGE}"),
        }
    }
    let host = sysinfo::System::host_name().context("cannot read hostname")?;
    let opts = EnrollOptions {
        server: server.with_context(|| format!("missing --server\n{USAGE}"))?,
        token: token.with_context(|| format!("missing --token\n{USAGE}"))?,
        config_dir,
        hostname: Hostname::new(host.clone())
            .with_context(|| format!("hostname {host:?} is not valid"))?,
    };
    let machine_id = enroll(&opts).await?;
    println!(
        "Enrolled as machine {machine_id}; config written to {}",
        opts.config_dir.display()
    );
    Ok(())
}
