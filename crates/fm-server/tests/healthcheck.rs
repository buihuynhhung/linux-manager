#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! `fm-server healthcheck` với server thật.

mod common;

use common::TestServer;
use fm_server::config::Config;
use fm_server::healthcheck;
use tokio::net::TcpListener;

fn config(server: &TestServer, web: std::net::SocketAddr) -> Config {
    Config {
        data_dir: server.dir.0.clone(),
        agent_listen: server.addr,
        server_names: vec!["127.0.0.1".into()],
        web_listen: web,
        web_cert: None,
        agent_deb: server.dir.0.join("fm-agent.deb"),
    }
}

#[tokio::test]
async fn healthy_when_both_listeners_answer() {
    let server = TestServer::start().await;
    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg = config(&server, web.local_addr().unwrap());
    healthcheck::run(&cfg).await.unwrap();
}

#[tokio::test]
async fn unhealthy_when_web_ui_is_down() {
    let server = TestServer::start().await;
    // Lấy một cổng rồi đóng ngay: không ai nghe ở đó.
    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = web.local_addr().unwrap();
    drop(web);
    let err = healthcheck::run(&config(&server, addr)).await.unwrap_err();
    assert!(format!("{err:#}").contains("web UI"), "{err:#}");
}

#[tokio::test]
async fn unhealthy_when_certificate_does_not_match_the_ca() {
    let server = TestServer::start().await;
    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = config(&server, web.local_addr().unwrap());
    // Tên không có trong chứng chỉ server.
    cfg.server_names = vec!["other.example".into()];
    let err = healthcheck::run(&cfg).await.unwrap_err();
    assert!(format!("{err:#}").contains("TLS"), "{err:#}");
}
