#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Đầu-cuối: agent đã enroll mở WebSocket mTLS tới gateway thật, gửi hello và
//! heartbeat; server cập nhật `machines` và `machine_state`.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{TempDir, TestServer};
use fm_agent::commands::{CommandGate, DoneLog};
use fm_agent::config::{AgentConfig, CONFIG_FILE};
use fm_agent::connection::{AgentIdentity, Connector, run_forever};
use fm_agent::enroll::enroll;
use fm_agent::executor::Executor;
use fm_agent::inventory::{Collect, InventoryHandle, build, spawn_collector};
use fm_agent::metrics::Metrics;
use fm_agent::system::HostSystem;
use fm_agent::update::UpdateHandle;
use fm_proto::{
    Action, CpuPct, DiskUsage, Hardware, Heartbeat, Hostname, Inventory, OsInfo, Package,
    PackageSource, PendingUpdate, UserActivity, Uuid,
};
use fm_server::audit::Actor;
use fm_server::commands;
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
            user_activity: Some(UserActivity::Idle { idle_s: 600 }),
            top_procs: None,
        }
    }
}

async fn enrolled_agent(server: &TestServer, dir: &TempDir) -> (i64, AgentConfig) {
    let opts = server.options(server.token().await, dir);
    let machine_id = enroll(&opts).await.unwrap();
    let config = AgentConfig::load(&opts.config_dir.join(CONFIG_FILE)).unwrap();
    (machine_id, config)
}

/// Inventory giả; `version` đổi thì danh sách gói đổi.
#[derive(Default, Clone)]
struct FakeInventory {
    version: Arc<std::sync::Mutex<u32>>,
}

impl Collect for FakeInventory {
    async fn collect(&self) -> anyhow::Result<Inventory> {
        let v = *self.version.lock().unwrap();
        let mut packages = vec![
            Package {
                name: "bash".into(),
                version: "5.2".into(),
                source: PackageSource::Deb,
            },
            Package {
                name: "firefox".into(),
                version: "133.0".into(),
                source: PackageSource::Snap,
            },
        ];
        if v > 0 {
            packages[0].version = format!("5.2+{v}");
            packages.push(Package {
                name: "libreoffice-calc".into(),
                version: "24.2".into(),
                source: PackageSource::Deb,
            });
        }
        Ok(build(
            Hardware {
                vendor: Some("Dell Inc.".into()),
                model: Some("OptiPlex 7090".into()),
                serial: None,
                bios_version: None,
                bios_date: None,
                cpu_model: "i5".into(),
                cpu_cores: 4,
                mem_total: 8_000,
            },
            OsInfo {
                id: "ubuntu".into(),
                version_id: "24.04".into(),
                pretty_name: "Ubuntu 24.04.1 LTS".into(),
                kernel: "6.8.0-49-generic".into(),
            },
            vec![],
            packages,
            vec![
                PendingUpdate {
                    name: "bash".into(),
                    version: "5.3".into(),
                    security: true,
                },
                PendingUpdate {
                    name: "vim".into(),
                    version: "9.2".into(),
                    security: false,
                },
            ],
            v == 0,
        ))
    }
}

fn spawn_agent(config: &AgentConfig, inventory: InventoryHandle) -> tokio::task::JoinHandle<()> {
    let connector = Connector::from_config(config).unwrap();
    // done.log nằm cạnh chứng chỉ, trong thư mục tạm của test.
    let done_log = config.cert_file.with_file_name("done.log");
    let gate = CommandGate::new(DoneLog::open(&done_log).unwrap());
    tokio::spawn(async move {
        let mut metrics = FakeMetrics;
        // Chỉ dùng lệnh refresh: không chạm vào hệ thống.
        let (executor, mut outbox) = Executor::new(gate, HostSystem, inventory.clone());
        run_forever(
            &connector,
            &identity(),
            &mut metrics,
            &inventory,
            &executor,
            &mut outbox,
            &UpdateHandle::disabled(),
        )
        .await;
    })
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

    let (inventory, _collector) = spawn_collector(FakeInventory::default());
    let agent = spawn_agent(&config, inventory);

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
                s.cpu_pct, s.mem_used, s.mem_total, s.disk_json, s.ips_json, s.logged_users_json,
                s.user_activity_json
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
    assert_eq!(
        row.user_activity_json.as_deref(),
        Some(r#"{"state":"idle","idle_s":600}"#)
    );
    // Heartbeat được ghi vào nhật ký hoạt động trong RAM (chưa đủ 15 phút).
    let t = fm_server::idle::Thresholds {
        idle_min: 5,
        cpu_max: 30.0,
    };
    assert!(
        !server
            .state
            .store
            .activity()
            .is_idle(machine_id, fm_server::unix_now(), t)
    );
    assert_eq!(
        server
            .state
            .store
            .activity()
            .idle_for_min(machine_id, fm_server::unix_now(), 30.0),
        Some(0)
    );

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

async fn packages(server: &TestServer, id: i64) -> Vec<(String, String, String)> {
    sqlx::query!(
        "SELECT name, version, source FROM packages WHERE machine_id = ? ORDER BY name, source",
        id
    )
    .fetch_all(&server.pool)
    .await
    .unwrap()
    .into_iter()
    .map(|r| (r.name, r.version, r.source))
    .collect()
}

async fn stored_hash(server: &TestServer, id: i64) -> Option<String> {
    sqlx::query_scalar!("SELECT hash FROM inventory WHERE machine_id = ?", id)
        .fetch_optional(&server.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn inventory_is_stored_and_replaced_when_it_changes() {
    let server = TestServer::start().await;
    let dir = TempDir::new("ws-inventory");
    let (machine_id, config) = enrolled_agent(&server, &dir).await;

    let fake = FakeInventory::default();
    let (inventory, _collector) = spawn_collector(fake.clone());
    let agent = spawn_agent(&config, inventory.clone());

    // Lần đầu: server chưa có inventory nên agent gửi ngay khi thu xong.
    eventually(|| async { stored_hash(&server, machine_id).await.is_some() }).await;
    let first = inventory.latest().unwrap().hash;
    assert_eq!(
        stored_hash(&server, machine_id).await,
        Some(first.to_string())
    );
    let row = sqlx::query!(
        "SELECT hw_json, os_json, net_json, updates_count, security_updates, reboot_required
         FROM inventory WHERE machine_id = ?",
        machine_id
    )
    .fetch_one(&server.pool)
    .await
    .unwrap();
    assert!(row.hw_json.contains("OptiPlex 7090"), "{}", row.hw_json);
    assert!(
        row.os_json.contains(r#""version_id":"24.04""#),
        "{}",
        row.os_json
    );
    assert_eq!(row.net_json, "[]");
    assert_eq!((row.updates_count, row.security_updates), (2, 1));
    assert_eq!(row.reboot_required, 1);
    let s = |a: &str, b: &str, c: &str| (a.to_owned(), b.to_owned(), c.to_owned());
    assert_eq!(
        packages(&server, machine_id).await,
        [s("bash", "5.2", "deb"), s("firefox", "133.0", "snap")]
    );

    // Máy cài thêm gói, refresh: cả bộ gói được thay.
    *fake.version.lock().unwrap() = 1;
    inventory.request_refresh();
    eventually(|| async { stored_hash(&server, machine_id).await != Some(first.to_string()) })
        .await;
    assert_eq!(
        packages(&server, machine_id).await,
        [
            s("bash", "5.2+1", "deb"),
            s("firefox", "133.0", "snap"),
            s("libreoffice-calc", "24.2", "deb"),
        ]
    );
    let reboot = sqlx::query_scalar!(
        "SELECT reboot_required FROM inventory WHERE machine_id = ?",
        machine_id
    )
    .fetch_one(&server.pool)
    .await
    .unwrap();
    assert_eq!(reboot, 0);

    agent.abort();
    let _ = agent.await;
}

#[tokio::test]
async fn reconnecting_agent_does_not_resend_unchanged_inventory() {
    let server = TestServer::start().await;
    let dir = TempDir::new("ws-inventory-again");
    let (machine_id, config) = enrolled_agent(&server, &dir).await;
    let (inventory, _collector) = spawn_collector(FakeInventory::default());

    let agent = spawn_agent(&config, inventory.clone());
    eventually(|| async { stored_hash(&server, machine_id).await.is_some() }).await;
    agent.abort();
    let _ = agent.await;
    eventually(|| async { !is_online(&server, machine_id).await }).await;

    // Đánh dấu bản đang lưu: nếu agent gửi lại, collected_at sẽ bị ghi đè.
    sqlx::query!(
        "UPDATE inventory SET collected_at = -1 WHERE machine_id = ?",
        machine_id
    )
    .execute(&server.pool)
    .await
    .unwrap();
    sqlx::query!(
        "UPDATE machine_state SET updated_at = -1 WHERE machine_id = ?",
        machine_id
    )
    .execute(&server.pool)
    .await
    .unwrap();

    let agent = spawn_agent(&config, inventory.clone());
    eventually(|| async { is_online(&server, machine_id).await }).await;
    // Agent gửi inventory (nếu có) trước heartbeat đầu tiên, và server xử lý
    // theo thứ tự: heartbeat đã ghi thì inventory, nếu có, cũng đã ghi.
    eventually(|| async {
        sqlx::query_scalar!(
            "SELECT updated_at FROM machine_state WHERE machine_id = ?",
            machine_id
        )
        .fetch_one(&server.pool)
        .await
        .unwrap()
            != -1
    })
    .await;
    let collected_at = sqlx::query_scalar!(
        "SELECT collected_at FROM inventory WHERE machine_id = ?",
        machine_id
    )
    .fetch_one(&server.pool)
    .await
    .unwrap();
    assert_eq!(collected_at, -1, "unchanged inventory is not sent again");

    // DB bị khôi phục về trạng thái chưa có inventory: lần nối sau agent gửi lại.
    agent.abort();
    let _ = agent.await;
    eventually(|| async { !is_online(&server, machine_id).await }).await;
    sqlx::query!("DELETE FROM inventory WHERE machine_id = ?", machine_id)
        .execute(&server.pool)
        .await
        .unwrap();
    let agent = spawn_agent(&config, inventory);
    eventually(|| async { stored_hash(&server, machine_id).await.is_some() }).await;
    agent.abort();
    let _ = agent.await;
}

async fn command_row(server: &TestServer, id: Uuid) -> (String, Option<String>) {
    let id = id.to_string();
    let row = sqlx::query!("SELECT status, log FROM commands WHERE id = ?", id)
        .fetch_one(&server.pool)
        .await
        .unwrap();
    (row.status, row.log)
}

#[tokio::test]
async fn command_created_offline_runs_once_when_the_machine_comes_back() {
    let server = TestServer::start().await;
    let dir = TempDir::new("ws-command");
    let (machine_id, config) = enrolled_agent(&server, &dir).await;

    // Máy offline lúc admin bấm: lệnh nằm chờ.
    let cmd_id = commands::create(
        &server.pool,
        &server.state.registry,
        machine_id,
        &Action::Refresh,
        Actor::System,
        fm_server::unix_now(),
    )
    .await
    .unwrap();
    assert_eq!(command_row(&server, cmd_id).await.0, "pending");

    // Máy online lại: lệnh được gửi, agent chạy và trả kết quả.
    let (inventory, _collector) = spawn_collector(FakeInventory::default());
    let agent = spawn_agent(&config, inventory.clone());
    eventually(|| async { command_row(&server, cmd_id).await.0 == "done" }).await;
    assert_eq!(
        command_row(&server, cmd_id).await.1.as_deref(),
        Some("inventory refresh requested")
    );
    agent.abort();
    let _ = agent.await;
    eventually(|| async { !is_online(&server, machine_id).await }).await;

    // Giả sử cmd_result bị mất cùng kết nối: server còn thấy `sent` và gửi lại
    // khi agent (đã khởi động lại) nối vào. Agent không chạy lần hai, chỉ trả
    // lại kết quả đã ghi trong done.log.
    let id = cmd_id.to_string();
    sqlx::query!(
        "UPDATE commands SET status = 'sent', log = NULL WHERE id = ?",
        id
    )
    .execute(&server.pool)
    .await
    .unwrap();
    let agent = spawn_agent(&config, inventory);
    eventually(|| async { command_row(&server, cmd_id).await.0 == "done" }).await;
    let log = command_row(&server, cmd_id).await.1.unwrap();
    assert!(log.contains("not run again"), "{log}");
    agent.abort();
    let _ = agent.await;
}
