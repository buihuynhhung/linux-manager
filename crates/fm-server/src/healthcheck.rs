//! `fm-server healthcheck`: healthcheck của Docker Compose.
//!
//! Image không có shell hay curl, nên chính binary tự kiểm tra:
//! - `GET /healthz` trên gateway agent qua TLS, xác minh bằng CA nội bộ
//!   (`<data>/ca/ca.crt`) với tên đầu tiên trong `FM_SERVER_NAMES`;
//! - mở được kết nối TCP tới cổng trang quản lý.
//!
//! Thoát mã 0 khi cả hai đều ổn.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use http_body_util::Empty;
use hyper::body::Bytes;
use hyper::header::HOST;
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::config::Config;

const TIMEOUT: Duration = Duration::from_secs(5);

/// Địa chỉ để tự kết nối tới một listener: `0.0.0.0`/`::` thành loopback.
pub fn local_addr(listen: SocketAddr) -> SocketAddr {
    let ip = match listen.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, listen.port())
}

pub async fn run(config: &Config) -> anyhow::Result<()> {
    timeout(TIMEOUT, check_agent_gateway(config))
        .await
        .context("agent gateway did not answer in time")??;
    let web = local_addr(config.web_listen);
    timeout(TIMEOUT, TcpStream::connect(web))
        .await
        .context("web UI did not answer in time")?
        .with_context(|| format!("connect to web UI at {web}"))?;
    Ok(())
}

async fn check_agent_gateway(config: &Config) -> anyhow::Result<()> {
    let ca_path = config.ca_dir().join("ca.crt");
    let ca = CertificateDer::from_pem_file(&ca_path)
        .with_context(|| format!("read {}", ca_path.display()))?;
    let mut roots = RootCertStore::empty();
    roots.add(ca)?;
    let tls = rustls::ClientConfig::builder_with_provider(crate::crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = config
        .server_names
        .first()
        .context("FM_SERVER_NAMES is empty")?
        .clone();
    let server_name = ServerName::try_from(name.clone())
        .with_context(|| format!("invalid server name {name:?}"))?;

    let addr = local_addr(config.agent_listen);
    let tcp = TcpStream::connect(addr)
        .await
        .with_context(|| format!("connect to agent gateway at {addr}"))?;
    let stream = TlsConnector::from(Arc::new(tls))
        .connect(server_name, tcp)
        .await
        .context("TLS handshake with agent gateway failed")?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    let conn_task = tokio::spawn(conn);
    let resp = sender
        .send_request(
            Request::get("/healthz")
                .header(HOST, name)
                .body(Empty::<Bytes>::new())?,
        )
        .await?;
    conn_task.abort();
    if resp.status() != StatusCode::OK {
        bail!("agent gateway /healthz returned {}", resp.status());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unspecified_listen_addresses_map_to_loopback() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert_eq!(local_addr(a("0.0.0.0:8443")), a("127.0.0.1:8443"));
        assert_eq!(local_addr(a("[::]:443")), a("[::1]:443"));
        assert_eq!(local_addr(a("10.8.0.1:443")), a("10.8.0.1:443"));
    }
}
