#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Đầu-cuối tự cập nhật agent: server phát gói đã ký và báo trong `welcome`;
//! agent tải qua mTLS, kiểm tra chữ ký và SHA-256, rồi gọi `dpkg -i` (bản giả,
//! không cài thật) và báo cần khởi động lại.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{TempDir, TestServer};
use fm_agent::commands::{CommandGate, DoneLog};
use fm_agent::config::{AgentConfig, CONFIG_FILE};
use fm_agent::connection::{AgentIdentity, Connector, run_forever};
use fm_agent::enroll::enroll;
use fm_agent::executor::Executor;
use fm_agent::inventory::{Collect, spawn_collector};
use fm_agent::metrics::Metrics;
use fm_agent::system::{DesktopUser, Output, Prog, Run, RunError, System};
use fm_agent::update::{self, Updater};
use fm_proto::{AgentVersion, CpuPct, Heartbeat, Hostname, PackageHash, SignedManifest};
use fm_server::agent_package::AgentPackage;
use fm_server::presence::PresenceConfig;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

#[derive(Default, Clone)]
struct FakeSystem {
    runs: Arc<Mutex<Vec<Run>>>,
}

impl System for FakeSystem {
    async fn run(&self, run: &Run) -> Result<Output, RunError> {
        self.runs.lock().unwrap().push(run.clone());
        Ok(Output {
            code: Some(0),
            text: String::new(),
        })
    }
    fn dpkg_locked(&self) -> bool {
        false
    }
    fn dpkg_interrupted(&self) -> bool {
        false
    }
    fn desktop_users(&self) -> Vec<DesktopUser> {
        Vec::new()
    }
}

struct NoInventory;

impl Collect for NoInventory {
    async fn collect(&self) -> anyhow::Result<fm_proto::Inventory> {
        anyhow::bail!("no inventory in this test")
    }
}

struct FakeMetrics;

impl Metrics for FakeMetrics {
    fn heartbeat(&mut self) -> Heartbeat {
        Heartbeat {
            cpu_pct: CpuPct::new(1.0).unwrap(),
            mem_used: 1,
            mem_total: 2,
            disks: vec![],
            uptime_s: 1,
            ips: vec![],
            logged_users: vec![],
            user_activity: None,
            top_procs: None,
        }
    }
}

fn signed_package(key: &Ed25519KeyPair, bytes: &[u8], version: AgentVersion) -> AgentPackage {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut sha = [0u8; 32];
    sha.copy_from_slice(digest.as_ref());
    let sha256 = PackageHash(sha);
    let sig = key.sign(SignedManifest::signed_text(version, &sha256).as_bytes());
    let mut signature = [0u8; 64];
    signature.copy_from_slice(sig.as_ref());
    let manifest = SignedManifest {
        version,
        sha256,
        signature,
    };
    let mut pkg = AgentPackage::new(bytes.to_vec());
    pkg.set_signature(&manifest.to_text()).unwrap();
    pkg
}

fn keypair() -> Ed25519KeyPair {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
}

async fn start(pkg: AgentPackage) -> (TestServer, AgentConfig, TempDir) {
    let presence = PresenceConfig {
        agent_update: pkg.update_offer(),
        ..PresenceConfig::default()
    };
    let server = TestServer::start_full(presence, Some(Arc::new(pkg))).await;
    let dir = TempDir::new("self-update");
    let opts = server.options(server.token().await, &dir);
    enroll(&opts).await.unwrap();
    let config = AgentConfig::load(&opts.config_dir.join(CONFIG_FILE)).unwrap();
    (server, config, dir)
}

/// Chạy agent với updater; trả phiên bản đã cài (nếu có trong `wait`).
async fn run_agent(
    config: &AgentConfig,
    dir: &TempDir,
    public_key: [u8; 32],
    system: FakeSystem,
    wait: Duration,
) -> Option<AgentVersion> {
    let gate = CommandGate::new(DoneLog::open(&dir.0.join("done.log")).unwrap());
    let (inventory, _collector) = spawn_collector(NoInventory);
    let (executor, mut outbox) = Executor::new(gate, system.clone(), inventory.clone());
    let updater = Updater {
        system,
        fetch: Connector::from_config(config).unwrap(),
        public_key: Some(public_key),
        current: AgentVersion::new(0, 1, 0),
        state_dir: dir.0.clone(),
        busy: executor.busy_lock(),
    };
    let (updates, installed) = update::spawn(updater);
    let connector = Connector::from_config(config).unwrap();
    let identity = AgentIdentity {
        agent_version: "0.1.0".into(),
        hostname: Hostname::new("ws-update".into()).unwrap(),
    };
    let agent = async {
        let mut metrics = FakeMetrics;
        run_forever(
            &connector,
            &identity,
            &mut metrics,
            &inventory,
            &executor,
            &mut outbox,
            &updates,
        )
        .await;
    };
    tokio::select! {
        () = agent => None,
        v = installed => v.ok(),
        () = tokio::time::sleep(wait) => None,
    }
}

#[tokio::test]
async fn agent_installs_a_signed_newer_package_and_asks_to_restart() {
    let key = keypair();
    let deb = b"!<arch>\nfm-agent 0.2.0".to_vec();
    let pkg = signed_package(&key, &deb, AgentVersion::new(0, 2, 0));
    let (_server, config, dir) = start(pkg).await;
    let system = FakeSystem::default();
    let public = key.public_key().as_ref().try_into().unwrap();

    let installed = run_agent(
        &config,
        &dir,
        public,
        system.clone(),
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(installed, Some(AgentVersion::new(0, 2, 0)));

    let runs = system.runs.lock().unwrap().clone();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].prog, Prog::Dpkg);
    let deb_path = dir.0.join("fm-agent-update.deb");
    assert_eq!(
        runs[0].args,
        ["--force-confold", "-i", deb_path.to_str().unwrap()]
    );
    // Gói tạm bị xóa sau khi cài; lần thử được ghi lại.
    assert!(!deb_path.exists());
    let attempt = std::fs::read_to_string(dir.0.join(update::ATTEMPT_FILE)).unwrap();
    assert!(attempt.starts_with("0.2.0 "));
}

#[tokio::test]
async fn package_signed_with_another_key_is_never_installed() {
    let deb = b"!<arch>\nevil".to_vec();
    let pkg = signed_package(&keypair(), &deb, AgentVersion::new(9, 9, 9));
    let (_server, config, dir) = start(pkg).await;
    let system = FakeSystem::default();
    let trusted: [u8; 32] = keypair().public_key().as_ref().try_into().unwrap();

    let installed = run_agent(
        &config,
        &dir,
        trusted,
        system.clone(),
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(installed, None);
    assert!(system.runs.lock().unwrap().is_empty());
    assert!(!dir.0.join("fm-agent-update.deb").exists());
}
