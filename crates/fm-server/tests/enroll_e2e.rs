#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Đầu-cuối: `fm_agent::enroll` gọi gateway thật qua TLS trên 127.0.0.1.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use common::{TempDir, now_dt};
use fm_agent::config::{AgentConfig, CONFIG_FILE};
use fm_agent::enroll::{EnrollOptions, enroll};
use fm_proto::{EnrollToken, Fingerprint, Hostname};
use fm_server::audit::Actor;
use fm_server::enroll::create_token;
use fm_server::gateway::{self, AppState};
use fm_server::pki::Ca;
use fm_server::{db, unix_now};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use sqlx::SqlitePool;
use tokio::net::{TcpListener, TcpStream};

struct Server {
    addr: SocketAddr,
    pool: SqlitePool,
    ca: Arc<Ca>,
    _dir: TempDir,
}

async fn start_server() -> Server {
    let dir = TempDir::new("e2e-server");
    let ca = Ca::load_or_create(&dir.0.join("ca"), now_dt()).unwrap();
    let pool = db::open_in_memory().await.unwrap();
    let tls = gateway::tls_config(&ca, &["127.0.0.1".to_owned()]).unwrap();
    let ca = Arc::new(ca);
    let app = gateway::router(AppState {
        pool: pool.clone(),
        ca: ca.clone(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(gateway::serve(listener, tls, app));
    Server {
        addr,
        pool,
        ca,
        _dir: dir,
    }
}

impl Server {
    async fn token(&self) -> EnrollToken {
        create_token(&self.pool, &self.ca, Actor::System, unix_now())
            .await
            .unwrap()
            .0
    }

    fn options(&self, token: EnrollToken, dir: &TempDir) -> EnrollOptions {
        EnrollOptions {
            server: self.addr.to_string(),
            token,
            config_dir: dir.0.join("etc-fm-agent"),
            hostname: Hostname::new("ws-e2e".into()).unwrap(),
        }
    }
}

#[tokio::test]
async fn agent_enrolls_and_can_use_its_certificate() {
    let server = start_server().await;
    let agent_dir = TempDir::new("e2e-agent");
    let opts = server.options(server.token().await, &agent_dir);

    let machine_id = enroll(&opts).await.unwrap();

    let config = AgentConfig::load(&opts.config_dir.join(CONFIG_FILE)).unwrap();
    assert_eq!(config.server, server.addr.to_string());

    // CA lưu trên máy đúng là CA của server.
    let ca_pem = std::fs::read_to_string(&config.ca_file).unwrap();
    assert_eq!(ca_pem, server.ca.cert_pem());

    // Fingerprint trong DB khớp chứng chỉ agent đã lưu.
    let cert_pem = std::fs::read_to_string(&config.cert_file).unwrap();
    let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap();
    let stored = sqlx::query_scalar!(
        "SELECT cert_fingerprint FROM machines WHERE id = ?",
        machine_id
    )
    .fetch_one(&server.pool)
    .await
    .unwrap();
    assert_eq!(stored, Some(fm_agent::fingerprint(&cert_der).to_string()));

    // Kết nối như ở bước 1.3: tin CA đã lưu và xuất trình chứng chỉ client.
    // Chứng chỉ client sai thì server từ chối ở bước bắt tay.
    let key = PrivateKeyDer::from_pem_file(&config.key_file).unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca_pem.as_bytes()).unwrap())
        .unwrap();
    let client = rustls::ClientConfig::builder_with_provider(fm_agent::crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![cert_der], key)
        .unwrap();
    let tcp = TcpStream::connect(server.addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(client))
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    assert!(tls.get_ref().1.peer_certificates().is_some());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&config.key_file)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[tokio::test]
async fn reused_token_is_rejected_over_the_network() {
    let server = start_server().await;
    let token = server.token().await;

    let first = TempDir::new("e2e-first");
    enroll(&server.options(token.clone(), &first))
        .await
        .unwrap();

    let second = TempDir::new("e2e-second");
    let err = enroll(&server.options(token, &second)).await.unwrap_err();
    assert!(err.to_string().contains("rejected the token"), "{err:#}");
    assert!(!second.0.join("etc-fm-agent").join(CONFIG_FILE).exists());
}

#[tokio::test]
async fn wrong_ca_fingerprint_aborts_before_sending_the_token() {
    let server = start_server().await;
    let mut token = server.token().await;
    let real_fp = token.ca_fingerprint;
    token.ca_fingerprint = Fingerprint::from_bytes([0xab; 32]);

    let dir = TempDir::new("e2e-wrong-ca");
    let err = enroll(&server.options(token.clone(), &dir))
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("TLS handshake failed"),
        "{err:#}"
    );

    // Token chưa bị gửi đi nên vẫn dùng được với fingerprint đúng.
    token.ca_fingerprint = real_fp;
    enroll(&server.options(token, &dir)).await.unwrap();
}

#[tokio::test]
async fn agent_refuses_to_enroll_twice() {
    let server = start_server().await;
    let dir = TempDir::new("e2e-twice");
    enroll(&server.options(server.token().await, &dir))
        .await
        .unwrap();
    let err = enroll(&server.options(server.token().await, &dir))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("already enrolled"), "{err:#}");
}
