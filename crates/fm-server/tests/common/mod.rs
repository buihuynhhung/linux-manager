#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use fm_agent::enroll::EnrollOptions;
use fm_proto::{EnrollRequest, EnrollToken, Hostname, TokenSecret};
use fm_server::audit::Actor;
use fm_server::enroll::create_token;
use fm_server::gateway::{self, AppState};
use fm_server::pki::Ca;
use fm_server::presence::PresenceConfig;
use fm_server::{db, unix_now};
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use sqlx::SqlitePool;
use tokio::net::TcpListener;

pub const NOW: i64 = 1_765_790_000;

pub fn now_dt() -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp(NOW).unwrap()
}

/// Thư mục tạm riêng cho mỗi test, tự xóa khi drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let rand: [u8; 8] = fm_server::pki::random_bytes().unwrap();
        let dir =
            std::env::temp_dir().join(format!("fm-test-{tag}-{}", fm_proto::hex::encode(&rand)));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn ed25519_csr(params: CertificateParams) -> String {
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    params.serialize_request(&key).unwrap().pem().unwrap()
}

/// Gateway thật trên 127.0.0.1 (cổng ngẫu nhiên), DB trong RAM.
pub struct TestServer {
    pub addr: SocketAddr,
    pub pool: SqlitePool,
    pub ca: Arc<Ca>,
    pub state: AppState,
    pub dir: TempDir,
}

impl TestServer {
    pub async fn start() -> Self {
        Self::start_with(PresenceConfig::default()).await
    }

    pub async fn start_with(presence: PresenceConfig) -> Self {
        Self::start_full(presence, None).await
    }

    pub async fn start_full(
        presence: PresenceConfig,
        package: Option<Arc<fm_server::agent_package::AgentPackage>>,
    ) -> Self {
        let dir = TempDir::new("server");
        let ca = Ca::load_or_create(&dir.0.join("ca"), now_dt()).unwrap();
        let pool = db::open_in_memory().await.unwrap();
        let tls = gateway::tls_config(&ca, &["127.0.0.1".to_owned()]).unwrap();
        let ca = Arc::new(ca);
        let mut state = AppState::new(pool.clone(), ca.clone());
        state.presence = presence;
        state.package = package;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(gateway::serve(
            listener,
            tls,
            gateway::router(state.clone()),
        ));
        Self {
            addr,
            pool,
            ca,
            state,
            dir,
        }
    }

    pub async fn token(&self) -> EnrollToken {
        create_token(&self.pool, &self.ca, Actor::System, unix_now())
            .await
            .unwrap()
            .0
    }

    pub fn options(&self, token: EnrollToken, dir: &TempDir) -> EnrollOptions {
        EnrollOptions {
            server: self.addr.to_string(),
            token,
            config_dir: dir.0.join("etc-fm-agent"),
            hostname: Hostname::new("ws-e2e".into()).unwrap(),
        }
    }
}

pub fn request(secret: &TokenSecret, csr_pem: String) -> EnrollRequest {
    EnrollRequest {
        token: secret.clone(),
        hostname: Hostname::new("ws-test".into()).unwrap(),
        csr_pem,
    }
}
