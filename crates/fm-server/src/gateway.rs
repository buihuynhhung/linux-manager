//! Gateway cho agent ở cổng 8443: TLS 1.3, chứng chỉ client ký bởi CA nội bộ.
//!
//! Kết nối không có chứng chỉ client vẫn được chấp nhận ở tầng TLS để máy
//! mới gọi được `POST /enroll`; mọi đường khác (WebSocket, bước 1.3) sẽ
//! bắt buộc có chứng chỉ client.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use fm_proto::{EnrollRequest, EnrollResponse};
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use rustls::RootCertStore;
use rustls::server::WebPkiClientVerifier;
use sqlx::SqlitePool;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::enroll::{self, EnrollError};
use crate::pki::Ca;
use crate::unix_now;

/// Giới hạn thân yêu cầu `/enroll` (CSR ed25519 chỉ vài trăm byte).
const ENROLL_BODY_LIMIT: usize = 16 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub ca: Arc<Ca>,
}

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
        .route("/enroll", post(enroll_handler))
        .layer(DefaultBodyLimit::max(ENROLL_BODY_LIMIT))
        .with_state(state)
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
            let service = TowerToHyperService::new(app);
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
