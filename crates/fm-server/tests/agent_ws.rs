#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Đầu-cuối: agent đã enroll mở WebSocket mTLS tới gateway thật, gửi hello và
//! heartbeat; server cập nhật `machines` và `machine_state`.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{TempDir, TestServer};
use fm_agent::config::{AgentConfig, CONFIG_FILE};
use fm_agent::connection::{AgentIdentity, Connector, run_forever};
use fm_agent::enroll::enroll;
use fm_agent::metrics::Metrics;
use fm_proto::{CpuPct, DiskUsage, Heartbeat, Hostname};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;

struct FakeMetrics;

impl Metrics for FakeMetrics {
    fn heartbeat(&mut self) -> Heartbeat {
        Heartbeat {
            cpu_pct: CpuPct::new(12.5).unwrap(),
            mem_used: 3_000,
            mem_total: 8_000,
            disks: vec![DiskUsage {
                mount: "/".into(),
                total: 100,
                used: 40,
            }],
            uptime_s: 3600,
            ips: vec!["10.8.0.12".parse().unwrap()],
            logged_users: vec!["hung".into()],
        }
    }
}

async fn enrolled_agent(server: &TestServer, dir: &TempDir) -> (i64, AgentConfig) {
    let opts = server.options(server.token().await, dir);
    let machine_id = enroll(&opts).await.unwrap();
    let config = AgentConfig::load(&opts.config_dir.join(CONFIG_FILE)).unwrap();
    (machine_id, config)
}

fn identity() -> AgentIdentity {
    AgentIdentity {
        agent_version: "0.1.0-test".into(),
        hostname: Hostname::new("ws-renamed".into()).unwrap(),
    }
}

/// Chờ tối đa 10 giây cho tới khi `check` đúng.
async fn eventually<F, Fut>(mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..200 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("condition not reached within 10 s");
}

async fn is_online(server: &TestServer, id: i64) -> bool {
    sqlx::query_scalar!("SELECT online FROM machines WHERE id = ?", id)
        .fetch_one(&server.pool)
        .await
        .unwrap()
        != 0
}

#[tokio::test]
async fn agent_connects_sends_heartbeat_and_goes_offline_on_disconnect() {
    let server = TestServer::start().await;
    let dir = TempDir::new("ws-agent");
    let (machine_id, config) = enrolled_agent(&server, &dir).await;
    assert!(!is_online(&server, machine_id).await);

    let connector = Connector::from_config(&config).unwrap();
    let agent = tokio::spawn(async move {
        let mut metrics = FakeMetrics;
        run_forever(&connector, &identity(), &mut metrics).await;
    });

    // Heartbeat đầu tiên được gửi ngay sau welcome.
    eventually(|| async {
        sqlx::query_scalar!(
            "SELECT COUNT(*) FROM machine_state WHERE machine_id = ?",
            machine_id
        )
        .fetch_one(&server.pool)
        .await
        .unwrap()
            == 1
    })
    .await;
    assert!(is_online(&server, machine_id).await);
    assert!(server.state.registry.is_online(machine_id));

    let row = sqlx::query!(
        "SELECT m.hostname, m.agent_version, m.last_seen,
                s.cpu_pct, s.mem_used, s.mem_total, s.disk_json, s.ips_json, s.logged_users_json
         FROM machines m JOIN machine_state s ON s.machine_id = m.id
         WHERE m.id = ?",
        machine_id
    )
    .fetch_one(&server.pool)
    .await
    .unwrap();
    assert_eq!(row.hostname, "ws-renamed", "hostname follows hello");
    assert_eq!(row.agent_version.as_deref(), Some("0.1.0-test"));
    assert!(row.last_seen.is_some());
    assert_eq!(row.cpu_pct, 12.5);
    assert_eq!((row.mem_used, row.mem_total), (3_000, 8_000));
    assert_eq!(row.disk_json, r#"[{"mount":"/","total":100,"used":40}]"#);
    assert_eq!(row.ips_json, r#"["10.8.0.12"]"#);
    assert_eq!(row.logged_users_json, r#"["hung"]"#);

    // Agent dừng (máy tắt, mất mạng có đóng TCP): server thấy ngay và offline.
    agent.abort();
    let _ = agent.await;
    eventually(|| async { !is_online(&server, machine_id).await }).await;
    assert!(!server.state.registry.is_online(machine_id));
}

#[tokio::test]
async fn reset_all_offline_on_startup() {
    let server = TestServer::start().await;
    let dir = TempDir::new("ws-reset");
    let (machine_id, _) = enrolled_agent(&server, &dir).await;
    sqlx::query!("UPDATE machines SET online = 1 WHERE id = ?", machine_id)
        .execute(&server.pool)
        .await
        .unwrap();
    server.state.store.reset_all_offline().await.unwrap();
    assert!(!is_online(&server, machine_id).await);
}

#[tokio::test]
async fn websocket_without_client_certificate_is_refused() {
    let server = TestServer::start().await;
    let mut roots = RootCertStore::empty();
    roots.add(server.ca.cert_der().clone()).unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(fm_agent::crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(server.addr).await.unwrap();
    let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    let err = tokio_tungstenite::client_async(format!("wss://{}/agent", server.addr), stream)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("401"), "{err}");
}

#[tokio::test]
async fn revoked_machine_cannot_connect() {
    let server = TestServer::start().await;
    let dir = TempDir::new("ws-revoked");
    let (machine_id, config) = enrolled_agent(&server, &dir).await;

    // Thu hồi: xóa fingerprint khỏi bảng machines.
    sqlx::query!(
        "UPDATE machines SET cert_fingerprint = NULL WHERE id = ?",
        machine_id
    )
    .execute(&server.pool)
    .await
    .unwrap();

    let connector = Connector::from_config(&config).unwrap();
    let err = connector.connect().await.err().unwrap();
    assert!(format!("{err:#}").contains("403"), "{err:#}");
}
