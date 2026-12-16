//! Gateway cho agent ở cổng 8443: TLS 1.3, chứng chỉ client ký bởi CA nội bộ.
//!
//! Kết nối không có chứng chỉ client vẫn được chấp nhận ở tầng TLS để máy
//! mới gọi được `POST /enroll`. WebSocket `/agent` bắt buộc có chứng chỉ
//! client, và máy được xác định theo fingerprint của chứng chỉ đó.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use fm_proto::{AgentFrame, EnrollRequest, EnrollResponse, Fingerprint, ServerFrame};
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use rustls::RootCertStore;
use rustls::server::WebPkiClientVerifier;
use sqlx::SqlitePool;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::agent_package::{self, AgentPackage};
use crate::enroll::{self, EnrollError};
use crate::pki::{self, Ca};
use crate::presence::{self, PresenceConfig, Registry, Transport};
use crate::state::SqliteStore;
use crate::unix_now;

/// Giới hạn thân yêu cầu `/enroll` (CSR ed25519 chỉ vài trăm byte).
const ENROLL_BODY_LIMIT: usize = 16 * 1024;
/// Giới hạn một khung WebSocket; inventory có vài nghìn gói vẫn dưới mức này.
const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub ca: Arc<Ca>,
    pub store: SqliteStore,
    pub registry: Registry,
    pub presence: PresenceConfig,
    /// Gói `.deb` của agent cho máy trạm tải về (nếu image có đóng sẵn).
    pub package: Option<Arc<AgentPackage>>,
}

impl AppState {
    pub fn new(pool: SqlitePool, ca: Arc<Ca>) -> Self {
        Self {
            store: SqliteStore::new(pool.clone()),
            pool,
            ca,
            registry: Registry::default(),
            presence: PresenceConfig::default(),
            package: None,
        }
    }
}

/// Fingerprint chứng chỉ client của kết nối TLS hiện tại (nếu có).
#[derive(Debug, Clone, Copy)]
pub struct PeerCert(pub Option<Fingerprint>);

pub fn tls_config(ca: &Ca, server_names: &[String]) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let provider = crate::crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.add(ca.cert_der().clone())?;
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .allow_unauthenticated()
            .build()?;
    let (chain, key) = ca.issue_server_cert(server_names, time::OffsetDateTime::now_utc())?;
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(chain, key)?;
    Ok(Arc::new(config))
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route(
            "/enroll",
            post(enroll_handler).layer(DefaultBodyLimit::max(ENROLL_BODY_LIMIT)),
        )
        .route("/agent", get(agent_ws))
        // Không cần chứng chỉ client: máy chưa enroll cũng tải được.
        .route(
            agent_package::DOWNLOAD_PATH,
            get(|State(s): State<AppState>| async move {
                agent_package::deb_response(s.package.as_deref())
            }),
        )
        .route(
            agent_package::SHA256_PATH,
            get(|State(s): State<AppState>| async move {
                agent_package::sha256_response(s.package.as_deref())
            }),
        )
        .route(
            agent_package::SIG_PATH,
            get(|State(s): State<AppState>| async move {
                agent_package::sig_response(s.package.as_deref())
            }),
        )
        // Cho `fm-server healthcheck` (healthcheck của Docker Compose).
        .route("/healthz", get(|| async { "ok" }))
        .with_state(state)
}

async fn agent_ws(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerCert>,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(fp) = peer.0 else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let machine_id = match state.store.machine_by_fingerprint(&fp).await {
        Ok(Some(id)) => id,
        Ok(None) => {
            // Chứng chỉ hợp lệ nhưng máy đã bị thu hồi.
            tracing::warn!(fingerprint = %fp, "unknown or revoked client certificate");
            return StatusCode::FORBIDDEN.into_response();
        }
        Err(err) => {
            tracing::error!(error = %err, "machine lookup failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    ws.max_message_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| async move {
            presence::run_session(
                machine_id,
                WsTransport(socket),
                &state.store,
                &state.registry,
                &state.presence,
            )
            .await;
        })
}

struct WsTransport(WebSocket);

impl Transport for WsTransport {
    async fn recv(&mut self) -> Option<anyhow::Result<AgentFrame>> {
        loop {
            return match self.0.recv().await? {
                Err(err) => Some(Err(err.into())),
                Ok(Message::Text(text)) => {
                    Some(serde_json::from_str(text.as_str()).map_err(Into::into))
                }
                Ok(Message::Binary(_)) => Some(Err(anyhow::anyhow!("binary frames are not used"))),
                Ok(Message::Close(_)) => None,
                // axum tự trả lời ping.
                Ok(Message::Ping(_) | Message::Pong(_)) => continue,
            };
        }
    }

    async fn send(&mut self, frame: &ServerFrame) -> anyhow::Result<()> {
        let text = serde_json::to_string(frame)?;
        self.0.send(Message::Text(text.into())).await?;
        Ok(())
    }

    async fn close(&mut self) {
        let _ = self.0.send(Message::Close(None)).await;
    }
}

async fn enroll_handler(
    State(state): State<AppState>,
    Json(req): Json<EnrollRequest>,
) -> Result<Json<EnrollResponse>, EnrollRejection> {
    match enroll::enroll(&state.pool, &state.ca, &req, unix_now()).await {
        Ok(resp) => Ok(Json(resp)),
        Err(err) => {
            // Lý do cụ thể chỉ ghi ở server; agent chỉ thấy mã lỗi chung.
            tracing::warn!(hostname = req.hostname.as_str(), error = %err, "enroll rejected");
            Err(EnrollRejection(err))
        }
    }
}

struct EnrollRejection(EnrollError);

impl IntoResponse for EnrollRejection {
    fn into_response(self) -> Response {
        let status = match self.0 {
            EnrollError::UnknownToken | EnrollError::TokenUsed | EnrollError::TokenExpired => {
                StatusCode::FORBIDDEN
            }
            EnrollError::Csr(crate::pki::CsrError::Internal(_)) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            EnrollError::Csr(_) => StatusCode::BAD_REQUEST,
            EnrollError::Db(_) | EnrollError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        status.into_response()
    }
}

/// Nhận kết nối mãi mãi; mỗi kết nối chạy trong task riêng.
pub async fn serve(
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    app: Router,
) -> anyhow::Result<()> {
    let acceptor = TlsAcceptor::from(tls);
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(err) => {
                tracing::warn!(error = %err, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                Ok(Ok(tls)) => tls,
                Ok(Err(err)) => {
                    tracing::debug!(%peer, error = %err, "TLS handshake failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%peer, "TLS handshake timed out");
                    return;
                }
            };
            let peer_cert = PeerCert(
                tls.get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|certs| certs.first())
                    .map(|cert| pki::fingerprint(cert)),
            );
            let service = TowerToHyperService::new(app.layer(Extension(peer_cert)));
            if let Err(err) = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), service)
                .with_upgrades()
                .await
            {
                tracing::debug!(%peer, error = %err, "connection error");
            }
        });
    }
}
