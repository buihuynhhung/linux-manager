//! fm-agent
//!
//! ```text
//! fm-agent enroll --server <host:port> --token <token> [--config-dir <dir>]
//! fm-agent run [--config <file>]      chạy service (systemd gọi lệnh này)
//! ```

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use fm_agent::activity::{self, Loginctl};
use fm_agent::commands::{CommandGate, DONE_LOG, DoneLog};
use fm_agent::config::{AgentConfig, CONFIG_FILE, DEFAULT_CONFIG_DIR};
use fm_agent::connection::{AgentIdentity, Connector, run_forever};
use fm_agent::enroll::{EnrollOptions, enroll};
use fm_agent::executor::Executor;
use fm_agent::inventory::{Collector, spawn_collector};
use fm_agent::metrics::SystemMetrics;
use fm_agent::system::HostSystem;
use fm_agent::update::{self, Updater};
use fm_proto::{EnrollToken, Hostname};
use tracing_subscriber::EnvFilter;

/// Thư mục trạng thái (`StateDirectory=fm-agent` trong unit systemd).
const STATE_DIR: &str = "/var/lib/fm-agent";

const USAGE: &str = "usage:
  fm-agent enroll --server <host:port> --token <token> [--config-dir <dir>]
  fm-agent run [--config <file>]";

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
        Some("run") => run_service(&args[1..]).await,
        Some("--version") => {
            println!(
                "fm-agent {} (protocol v{})",
                env!("CARGO_PKG_VERSION"),
                fm_proto::PROTO_VERSION
            );
            Ok(())
        }
        _ => bail!(USAGE),
    }
}

/// Đọc các cặp `--flag value`.
fn parse_flags<'a>(
    args: &'a [String],
    allowed: &[&str],
) -> anyhow::Result<Vec<(&'a str, &'a str)>> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        if !allowed.contains(&flag.as_str()) {
            bail!("unknown option {flag}\n{USAGE}");
        }
        let value = it
            .next()
            .with_context(|| format!("{flag} needs a value\n{USAGE}"))?;
        out.push((flag.as_str(), value.as_str()));
    }
    Ok(out)
}

fn local_hostname() -> anyhow::Result<Hostname> {
    let host = sysinfo::System::host_name().context("cannot read hostname")?;
    Hostname::new(host.clone()).with_context(|| format!("hostname {host:?} is not valid"))
}

async fn run_enroll(args: &[String]) -> anyhow::Result<()> {
    let mut server = None;
    let mut token = None;
    let mut config_dir = PathBuf::from(DEFAULT_CONFIG_DIR);
    for (flag, value) in parse_flags(args, &["--server", "--token", "--config-dir"])? {
        match flag {
            "--server" => server = Some(value.to_owned()),
            "--token" => token = Some(value.parse::<EnrollToken>().context("invalid --token")?),
            _ => config_dir = PathBuf::from(value),
        }
    }
    let opts = EnrollOptions {
        server: server.with_context(|| format!("missing --server\n{USAGE}"))?,
        token: token.with_context(|| format!("missing --token\n{USAGE}"))?,
        config_dir,
        hostname: local_hostname()?,
    };
    let machine_id = enroll(&opts).await?;
    println!(
        "Enrolled as machine {machine_id}; config written to {}",
        opts.config_dir.display()
    );
    Ok(())
}

async fn run_service(args: &[String]) -> anyhow::Result<()> {
    let mut config_path = Path::new(DEFAULT_CONFIG_DIR).join(CONFIG_FILE);
    for (_, value) in parse_flags(args, &["--config"])? {
        config_path = PathBuf::from(value);
    }
    let config = AgentConfig::load(&config_path)?;
    let connector = Connector::from_config(&config)?;
    let identity = AgentIdentity {
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        hostname: local_hostname()?,
    };
    let (activity, _sampler) = activity::spawn_sampler(Loginctl);
    let mut metrics = SystemMetrics::new()?.with_activity(activity);
    let done_log =
        DoneLog::open(Path::new(DONE_LOG)).with_context(|| format!("open {DONE_LOG}"))?;
    let (inventory, _collector) = spawn_collector(Collector::system());
    let (executor, mut outbox) =
        Executor::new(CommandGate::new(done_log), HostSystem, inventory.clone());
    let public_key = update::embedded_public_key();
    if public_key.is_none() {
        tracing::warn!("this build has no update public key; agent self-update is disabled");
    }
    let updater = Updater {
        system: HostSystem,
        fetch: Connector::from_config(&config)?,
        public_key,
        current: env!("CARGO_PKG_VERSION")
            .parse()
            .context("agent version is not MAJOR.MINOR.PATCH")?,
        state_dir: PathBuf::from(STATE_DIR),
        busy: executor.busy_lock(),
    };
    let (updates, installed) = update::spawn(updater);
    tracing::info!(server = config.server, "fm-agent starting");
    tokio::select! {
        () = run_forever(&connector, &identity, &mut metrics, &inventory, &executor, &mut outbox, &updates) => Ok(()),
        Ok(version) = installed => {
            // Thoát sạch; systemd (Restart=always) chạy binary mới.
            tracing::info!(%version, "exiting to run the updated agent");
            Ok(())
        }
        res = tokio::signal::ctrl_c() => {
            res?;
            tracing::info!("stopping");
            Ok(())
        }
    }
}
