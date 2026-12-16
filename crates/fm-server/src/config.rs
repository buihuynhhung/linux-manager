//! Cấu hình server, đọc từ biến môi trường (đặt trong docker-compose).
//!
//! - `FM_DATA_DIR`: thư mục dữ liệu, mặc định `/data` (chứa `fm.db` và `ca/`).
//! - `FM_AGENT_LISTEN`: địa chỉ gateway cho agent, mặc định `0.0.0.0:8443`.
//! - `FM_SERVER_NAMES`: tên DNS/IP ghi vào chứng chỉ server, cách nhau bằng
//!   dấu phẩy, mặc định `localhost`. Agent kết nối bằng một trong các tên này.
//!   Cũng là tên ghi vào chứng chỉ của trang quản lý.
//! - `FM_WEB_LISTEN`: địa chỉ trang quản lý, mặc định `0.0.0.0:443`.
//! - `FM_WEB_CERT`, `FM_WEB_KEY`: file PEM (chuỗi chứng chỉ, khóa riêng) cho trang
//!   quản lý nếu muốn dùng chứng chỉ của công ty; phải đặt cả hai hoặc không đặt.
//!   Không đặt thì server tự cấp từ CA web nội bộ (`<data>/ca/web-ca.crt`).
//! - `FM_AGENT_DEB`: gói `.deb` của agent để máy trạm tải về, mặc định
//!   `/dist/fm-agent.deb` (image Docker đóng sẵn). Không có file thì bỏ qua.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Context;

#[derive(Debug, Clone)]
pub struct Config {
    pub data_dir: PathBuf,
    pub agent_listen: SocketAddr,
    pub server_names: Vec<String>,
    pub web_listen: SocketAddr,
    /// (chứng chỉ, khóa) của công ty cho cổng 443, nếu có.
    pub web_cert: Option<(PathBuf, PathBuf)>,
    pub agent_deb: PathBuf,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let var =
            |name: &str, default: &str| std::env::var(name).unwrap_or_else(|_| default.to_owned());
        let agent_listen = var("FM_AGENT_LISTEN", "0.0.0.0:8443");
        let server_names: Vec<String> = var("FM_SERVER_NAMES", "localhost")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        anyhow::ensure!(!server_names.is_empty(), "FM_SERVER_NAMES is empty");
        let web_listen = var("FM_WEB_LISTEN", "0.0.0.0:443");
        let web_cert = match (
            std::env::var_os("FM_WEB_CERT"),
            std::env::var_os("FM_WEB_KEY"),
        ) {
            (Some(cert), Some(key)) => Some((PathBuf::from(cert), PathBuf::from(key))),
            (None, None) => None,
            _ => anyhow::bail!("set both FM_WEB_CERT and FM_WEB_KEY, or neither"),
        };
        Ok(Self {
            data_dir: PathBuf::from(var("FM_DATA_DIR", "/data")),
            agent_listen: agent_listen
                .parse()
                .with_context(|| format!("FM_AGENT_LISTEN={agent_listen}"))?,
            server_names,
            web_listen: web_listen
                .parse()
                .with_context(|| format!("FM_WEB_LISTEN={web_listen}"))?,
            web_cert,
            agent_deb: PathBuf::from(var("FM_AGENT_DEB", "/dist/fm-agent.deb")),
        })
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("fm.db")
    }

    /// `host:port` mà máy trạm dùng để tới cổng agent (tên đầu tiên trong
    /// `FM_SERVER_NAMES`).
    pub fn agent_address(&self) -> String {
        let name = self
            .server_names
            .first()
            .map_or("localhost", String::as_str);
        let host = if name.contains(':') {
            format!("[{name}]")
        } else {
            name.to_owned()
        };
        format!("{host}:{}", self.agent_listen.port())
    }

    pub fn ca_dir(&self) -> PathBuf {
        self.data_dir.join("ca")
    }
}
