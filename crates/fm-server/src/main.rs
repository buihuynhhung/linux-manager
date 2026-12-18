//! fm-server
//!
//! ```text
//! fm-server [serve]        chạy server
//! fm-server token create   tạo token đăng ký máy (dùng một lần, hạn 24 giờ)
//! fm-server healthcheck    kiểm tra server đang chạy (healthcheck của Docker)
//! ```

use std::sync::Arc;

use anyhow::{Context, bail};
use fm_server::agent_package::AgentPackage;
use fm_server::audit::Actor;
use fm_server::config::Config;
use fm_server::gateway::{self, AppState};
use fm_server::pki::{Ca, WEB_CA_CERT_FILE};
use fm_server::web::{self, WebState};
use fm_server::{auth, autoupdate, commands, db, enroll, schedules, unix_now};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

const USAGE: &str = "usage: fm-server [serve] | fm-server token create | fm-server healthcheck";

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
        ["healthcheck"] => fm_server::healthcheck::run(&config).await,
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
    let mut state = AppState::new(pool.clone(), Arc::new(ca));
    // Vừa khởi động thì chưa máy nào có kết nối.
    state.store.reset_all_offline().await?;

    let package = AgentPackage::load(&config.agent_deb)?;
    match &package {
        Some(p) => tracing::info!(
            path = %config.agent_deb.display(),
            sha256 = p.sha256(),
            bytes = p.size(),
            signed_version = p.version().map(|v| v.to_string()),
            "serving agent package"
        ),
        None => tracing::info!(
            path = %config.agent_deb.display(),
            "no agent package; /download/fm-agent.deb returns 404"
        ),
    }
    state.presence.agent_update = package.as_ref().and_then(|p| p.update_offer());
    state.package = package.clone();
    let mut web_state = WebState::new(pool, state.store.clone(), state.registry.clone());
    web_state.package = package;
    web_state.agent_address = config.agent_address();
    web_state.agent_ca = Some(state.ca.fingerprint());
    if let Some(password) =
        auth::ensure_first_admin(&web_state.pool, &web_state.hashing, unix_now()).await?
    {
        // Ngoại lệ có chủ đích của quy tắc không log bí mật (DESIGN.md): mật khẩu
        // tạm chỉ in một lần, và lần đăng nhập đầu bắt đổi mật khẩu + bật TOTP.
        tracing::warn!(
            username = "admin",
            temporary_password = %password,
            "created the first admin account; log in and change the password now"
        );
    }
    let web_ca = Ca::load_or_create_web(&config.ca_dir(), time::OffsetDateTime::now_utc())?;
    let web_tls = web::tls_config(&web_ca, &config.server_names, config.web_cert.as_ref())?;
    if config.web_cert.is_none() {
        tracing::info!(
            ca = %config.ca_dir().join(WEB_CA_CERT_FILE).display(),
            "web certificate issued by the internal web CA; import this CA into browsers"
        );
    }

    let agent_listener = TcpListener::bind(config.agent_listen)
        .await
        .with_context(|| format!("bind {}", config.agent_listen))?;
    tracing::info!(addr = %config.agent_listen, names = ?config.server_names, "agent gateway listening");
    let web_listener = TcpListener::bind(config.web_listen)
        .await
        .with_context(|| format!("bind {}", config.web_listen))?;
    tracing::info!(addr = %config.web_listen, "web UI listening");

    let (expiry_pool, expiry_store) = (state.pool.clone(), state.store.clone());
    let scheduler = schedules::run_scheduler(
        state.pool.clone(),
        state.registry.clone(),
        state.store.clone(),
    );
    let auto_update = autoupdate::run_auto_update(
        state.pool.clone(),
        state.registry.clone(),
        state.store.clone(),
    );
    tokio::select! {
        () = commands::run_expiry(expiry_pool, expiry_store) => Ok(()),
        () = scheduler => Ok(()),
        () = auto_update => Ok(()),
        res = gateway::serve(agent_listener, tls, gateway::router(state)) => res,
        res = web::serve(web_listener, Some(web_tls), web::router(web_state)) => res,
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
