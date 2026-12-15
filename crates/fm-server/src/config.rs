//! Cấu hình server, đọc từ biến môi trường (đặt trong docker-compose).
//!
//! - `FM_DATA_DIR`: thư mục dữ liệu, mặc định `/data` (chứa `fm.db` và `ca/`).
//! - `FM_AGENT_LISTEN`: địa chỉ gateway cho agent, mặc định `0.0.0.0:8443`.
//! - `FM_SERVER_NAMES`: tên DNS/IP ghi vào chứng chỉ server, cách nhau bằng
//!   dấu phẩy, mặc định `localhost`. Agent kết nối bằng một trong các tên này.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Context;

#[derive(Debug, Clone)]
pub struct Config {
    pub data_dir: PathBuf,
    pub agent_listen: SocketAddr,
    pub server_names: Vec<String>,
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
        Ok(Self {
            data_dir: PathBuf::from(var("FM_DATA_DIR", "/data")),
            agent_listen: agent_listen
                .parse()
                .with_context(|| format!("FM_AGENT_LISTEN={agent_listen}"))?,
            server_names,
        })
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("fm.db")
    }

    pub fn ca_dir(&self) -> PathBuf {
        self.data_dir.join("ca")
    }
}
