//! fm-server: gateway cho agent (8443), trang quản lý (443) và SQLite.

pub mod agent_package;
pub mod audit;
pub mod auth;
pub mod autoupdate;
pub mod commands;
pub mod config;
pub mod cpualert;
pub mod db;
pub mod enroll;
pub mod gateway;
pub mod healthcheck;
pub mod idle;
pub mod pki;
pub mod presence;
pub mod revoke;
pub mod schedules;
pub mod state;
pub mod tags;
pub mod users;
pub mod web;

/// Crypto provider cho rustls: dùng ring (đã chọn để không phải build aws-lc-rs).
/// Từ rustls 0.23.48 provider này bị đánh dấu deprecated vì không có trao đổi
/// khóa hậu lượng tử; chấp nhận được cho mạng LAN/VPN nội bộ. Xem DESIGN.md.
#[allow(deprecated)]
pub fn crypto_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rustls::crypto::ring::default_provider())
}

/// Thời gian hiện tại, Unix giây.
pub fn unix_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
