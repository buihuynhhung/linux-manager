//! Trang quản lý ở cổng 443: HTML render phía server (askama) + htmx, file
//! tĩnh nhúng vào binary (rust-embed), cập nhật online/offline qua SSE.

mod alerts;
mod autoupdate;
mod commands;
mod csv;
mod history;
mod install;
mod login;
mod machines;
mod schedules;
mod session;
mod software;
mod users;

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::extract::Request;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use rust_embed::RustEmbed;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sqlx::SqlitePool;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::agent_package::AgentPackage;
use crate::auth::{LoginLimiter, PasswordHashing};
use crate::pki::Ca;
use crate::presence::Registry;
use crate::state::SqliteStore;

pub use session::SESSION_COOKIE;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct WebState {
    pub pool: SqlitePool,
    pub store: SqliteStore,
    pub hashing: PasswordHashing,
    pub limiter: LoginLimiter,
    /// Kết nối agent đang mở (dùng chung với gateway), để lệnh mới được gửi
    /// ngay khi máy online.
    pub registry: Registry,
    /// Gói `.deb` của agent (để hiện SHA-256 và lệnh cài) và địa chỉ cổng
    /// agent mà máy trạm dùng, ví dụ `fm.cba-ops:8443`.
    pub package: Option<Arc<AgentPackage>>,
    pub agent_address: String,
    /// Fingerprint của CA kênh agent, để tạo token đăng ký trên trang Cài
    /// agent. `None` thì trang chỉ hướng dẫn tạo token bằng CLI.
    pub agent_ca: Option<fm_proto::Fingerprint>,
}

impl WebState {
    pub fn new(pool: SqlitePool, store: SqliteStore, registry: Registry) -> Self {
        Self {
            pool,
            store,
            registry,
            package: None,
            agent_address: "localhost:8443".into(),
            agent_ca: None,
            hashing: PasswordHashing::default(),
            limiter: LoginLimiter::default(),
        }
    }
}

/// IP của trình duyệt (dùng cho chống dò mật khẩu và audit).
#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub IpAddr);

#[derive(RustEmbed)]
#[folder = "static/"]
struct Assets;

/// Chứng chỉ cho cổng 443: file của công ty nếu có, nếu không thì cấp từ CA
/// web nội bộ (ECDSA P-256, trình duyệt nhận được sau khi import web-ca.crt).
pub fn tls_config(
    web_ca: &Ca,
    server_names: &[String],
    company_cert: Option<&(std::path::PathBuf, std::path::PathBuf)>,
) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let (chain, key) = match company_cert {
        Some((cert, key)) => load_pem_cert(cert, key)?,
        None => web_ca.issue_server_cert(server_names, time::OffsetDateTime::now_utc())?,
    };
    let mut config = rustls::ServerConfig::builder_with_provider(crate::crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn load_pem_cert(
    cert: &Path,
    key: &Path,
) -> anyhow::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let chain = CertificateDer::pem_file_iter(cert)
        .with_context(|| format!("read {}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parse {}", cert.display()))?;
    anyhow::ensure!(!chain.is_empty(), "{} has no certificate", cert.display());
    let key =
        PrivateKeyDer::from_pem_file(key).with_context(|| format!("read {}", key.display()))?;
    Ok((chain, key))
}

pub fn router(state: WebState) -> Router {
    Router::new()
        .route("/", get(machines::list))
        .route("/machines.csv", get(machines::export_csv))
        .route("/software.csv", get(software::export_csv))
        .route("/machines/{id}", get(machines::detail))
        .route("/machines/{id}/row", get(machines::row))
        .route("/machines/{id}/status", get(machines::status))
        .route("/machines/{id}/packages", get(machines::packages))
        .route("/machines/{id}/tags", post(machines::set_tags))
        .route("/bulk", post(commands::bulk))
        .route("/software", get(software::search))
        .route(
            "/machines/{id}/commands",
            get(commands::recent).post(commands::create),
        )
        .route("/machines/{id}/cpu-alerts", get(alerts::machine_alerts))
        .route("/alerts", get(alerts::list))
        .route("/alerts/{id}/ack", post(alerts::ack))
        .route("/alerts/{id}/allow", post(alerts::allow))
        .route("/alerts/ignores", post(alerts::add_ignore))
        .route("/alerts/ignores/{id}/delete", post(alerts::delete_ignore))
        .route("/history", get(history::history))
        .route("/history/{cmd_id}", get(commands::command_detail))
        .route("/history/{cmd_id}/cancel", post(commands::cancel))
        .route("/audit", get(history::audit))
        .route("/schedules", get(schedules::list).post(schedules::create))
        .route("/schedules/{id}/toggle", post(schedules::toggle))
        .route("/schedules/{id}/delete", post(schedules::delete))
        .route(
            "/auto-update",
            get(autoupdate::list).post(autoupdate::create),
        )
        .route("/auto-update/{id}/toggle", post(autoupdate::toggle))
        .route("/auto-update/{id}/delete", post(autoupdate::delete))
        .route("/users", get(users::list).post(users::create))
        .route("/users/{id}/role", post(users::set_role))
        .route("/users/{id}/reset", post(users::reset))
        .route("/install", get(install::page))
        .route("/install/token", post(install::create_token))
        .route("/machines/{id}/revoke", post(machines::revoke))
        .route("/events", get(machines::events))
        .route("/login", get(login::login_page).post(login::login_submit))
        .route(
            "/login/totp",
            get(login::totp_page).post(login::totp_submit),
        )
        .route("/setup", get(login::setup_page).post(login::setup_submit))
        .route("/logout", post(login::logout))
        .route("/static/{*path}", get(static_file))
        .route("/healthz", get(|| async { "ok" }))
        .layer(middleware::from_fn(check_origin))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit_once('.').map(|(_, ext)| ext) {
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        _ => "application/octet-stream",
    }
}

async fn static_file(axum::extract::Path(path): axum::extract::Path<String>) -> Response {
    match Assets::get(&path) {
        Some(file) => {
            let mime = content_type(&path).to_owned();
            (
                [
                    (header::CONTENT_TYPE, mime),
                    (header::CACHE_CONTROL, "public, max-age=3600".to_owned()),
                ],
                file.data,
            )
                .into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Chống CSRF thêm một lớp ngoài cookie `SameSite=Strict`: yêu cầu thay đổi
/// dữ liệu có header `Origin` thì Origin phải trùng với `Host`.
/// Thân yêu cầu tối đa đọc bỏ khi từ chối (form đăng nhập, đăng xuất rất nhỏ).
const DRAIN_LIMIT: usize = 64 * 1024;

async fn check_origin(req: Request, next: Next) -> Response {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        let origin = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok());
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .or_else(|| req.uri().authority().map(|a| a.as_str()));
        if let Some(origin) = origin {
            let origin_host = origin
                .strip_prefix("https://")
                .or_else(|| origin.strip_prefix("http://"));
            if origin_host.is_none() || origin_host != host {
                tracing::warn!(origin, ?host, "cross-origin request refused");
                // Đọc hết thân yêu cầu (có giới hạn) trước khi trả lời: đóng kết
                // nối khi còn dữ liệu chưa đọc làm TCP gửi RST, client có thể
                // mất luôn câu trả lời 403.
                let _ = axum::body::to_bytes(req.into_body(), DRAIN_LIMIT).await;
                return StatusCode::FORBIDDEN.into_response();
            }
        }
    }
    next.run(req).await
}

async fn security_headers(req: Request, next: Next) -> Response {
    let is_static = req.uri().path().starts_with("/static/");
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
             connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
        ),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        // Không dùng `no-referrer`: với chính sách đó trình duyệt gửi form với
        // `Origin: null` và `check_origin` chặn nhầm. `same-origin` vẫn không lộ
        // URL ra trang khác.
        HeaderValue::from_static("same-origin"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    if !is_static && !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

/// Lỗi phía server: ghi log, trả trang lỗi chung (không lộ chi tiết).
pub(crate) fn internal_error(err: impl std::fmt::Display) -> Response {
    tracing::error!(error = %err, "web request failed");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Html("<!doctype html><title>Lỗi</title><p>Lỗi phía server. Xem log để biết chi tiết.</p>"),
    )
        .into_response()
}

/// Phục vụ trang quản lý. `tls = None` chỉ dùng trong test (HTTP thường).
pub async fn serve(
    listener: TcpListener,
    tls: Option<Arc<rustls::ServerConfig>>,
    app: Router,
) -> anyhow::Result<()> {
    let acceptor = tls.map(TlsAcceptor::from);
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
            let service = TowerToHyperService::new(app.layer(Extension(ClientIp(peer.ip()))));
            let builder = auto::Builder::new(TokioExecutor::new());
            let result = match acceptor {
                Some(acceptor) => {
                    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                        Ok(Ok(tls)) => {
                            builder
                                .serve_connection_with_upgrades(TokioIo::new(tls), service)
                                .await
                        }
                        Ok(Err(err)) => {
                            tracing::debug!(%peer, error = %err, "TLS handshake failed");
                            return;
                        }
                        Err(_) => return,
                    }
                }
                None => {
                    builder
                        .serve_connection_with_upgrades(TokioIo::new(tcp), service)
                        .await
                }
            };
            if let Err(err) = result {
                tracing::debug!(%peer, error = %err, "web connection error");
            }
        });
    }
}
