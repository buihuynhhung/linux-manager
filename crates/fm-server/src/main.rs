//! fm-server
//!
//! ```text
//! fm-server [serve]        chạy server
//! fm-server token create   tạo token đăng ký máy (dùng một lần, hạn 24 giờ)
//! ```

use std::sync::Arc;

use anyhow::{Context, bail};
use fm_server::audit::Actor;
use fm_server::config::Config;
use fm_server::gateway::{self, AppState};
use fm_server::pki::Ca;
use fm_server::{db, enroll, unix_now};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

const USAGE: &str = "usage: fm-server [serve] | fm-server token create";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let config = Config::from_env()?;
    match args.as_slice() {
        [] | ["serve"] => serve(config).await,
        ["token", "create"] => token_create(config).await,
        _ => bail!(USAGE),
    }
}

async fn open(config: &Config) -> anyhow::Result<(sqlx::SqlitePool, Ca)> {
    std::fs::create_dir_all(&config.data_dir)
        .with_context(|| format!("create {}", config.data_dir.display()))?;
    let ca = Ca::load_or_create(&config.ca_dir(), time::OffsetDateTime::now_utc())?;
    let pool = db::open(&config.db_path()).await?;
    Ok((pool, ca))
}

async fn serve(config: Config) -> anyhow::Result<()> {
    let (pool, ca) = open(&config).await?;
    let tls = gateway::tls_config(&ca, &config.server_names)?;
    let state = AppState::new(pool, Arc::new(ca));
    // Vừa khởi động thì chưa máy nào có kết nối.
    state.store.reset_all_offline().await?;
    let app = gateway::router(state);
    let listener = TcpListener::bind(config.agent_listen)
        .await
        .with_context(|| format!("bind {}", config.agent_listen))?;
    tracing::info!(addr = %config.agent_listen, names = ?config.server_names, "agent gateway listening");

    tokio::select! {
        res = gateway::serve(listener, tls, app) => res,
        res = shutdown_signal() => {
            res?;
            tracing::info!("shutting down");
            Ok(())
        }
    }
}

/// Ctrl-C, hoặc SIGTERM khi `docker stop`.
async fn shutdown_signal() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res?,
            _ = term.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok(())
    }
}

async fn token_create(config: Config) -> anyhow::Result<()> {
    let (pool, ca) = open(&config).await?;
    let (token, expires_at) = enroll::create_token(&pool, &ca, Actor::System, unix_now()).await?;
    let expires = time::OffsetDateTime::from_unix_timestamp(expires_at)?;
    // Token chỉ in ra stdout cho admin, không đi qua tracing.
    println!("{token}");
    eprintln!("Token dùng một lần, hết hạn lúc {expires} (UTC).");
    eprintln!("Trên máy trạm: fm-agent enroll --server <host:8443> --token <token>");
    Ok(())
}
