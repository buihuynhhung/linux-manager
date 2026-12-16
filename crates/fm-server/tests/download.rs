#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Máy trạm tải gói `.deb` của agent ở cổng 8443, không cần chứng chỉ client.

mod common;

use std::sync::Arc;

use common::TestServer;
use fm_server::agent_package::AgentPackage;
use fm_server::presence::PresenceConfig;
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;

/// GET qua TLS, chỉ tin CA của server (như `curl --cacert ca.crt`).
async fn get(server: &TestServer, path: &str) -> (StatusCode, hyper::HeaderMap, Vec<u8>) {
    let mut roots = RootCertStore::empty();
    roots.add(server.ca.cert_der().clone()).unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(fm_server::crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(server.addr).await.unwrap();
    let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(conn);
    let resp = sender
        .send_request(
            Request::get(path)
                .header("host", "127.0.0.1")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, body)
}

#[tokio::test]
async fn package_and_checksum_are_served_without_client_certificate() {
    let deb = b"!<arch>\ndebian-binary   fake package".to_vec();
    let pkg = Arc::new(AgentPackage::new(deb.clone()));
    let server = TestServer::start_full(PresenceConfig::default(), Some(pkg.clone())).await;

    let (status, headers, body) = get(&server, "/download/fm-agent.deb").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers["content-type"],
        "application/vnd.debian.binary-package"
    );
    assert_eq!(body, deb);

    let (status, _, body) = get(&server, "/download/fm-agent.deb.sha256").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!("{}  fm-agent.deb\n", pkg.sha256())
    );
}

#[tokio::test]
async fn missing_package_is_404() {
    let server = TestServer::start().await;
    let (status, _, _) = get(&server, "/download/fm-agent.deb").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = get(&server, "/download/fm-agent.deb.sha256").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
