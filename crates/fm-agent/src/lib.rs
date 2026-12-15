//! fm-agent: thư viện dùng chung cho binary và test.

pub mod config;
pub mod connection;
pub mod enroll;
pub mod inventory;
pub mod metrics;
mod pinned;
pub mod users;

use std::sync::Arc;

use fm_proto::Fingerprint;

/// Crypto provider cho rustls: dùng ring, giống server. Từ rustls 0.23.48
/// provider này bị đánh dấu deprecated vì không có trao đổi khóa hậu lượng tử.
#[allow(deprecated)]
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// SHA-256 của một chứng chỉ DER.
pub fn fingerprint(der: &[u8]) -> Fingerprint {
    let digest = ring::digest::digest(&ring::digest::SHA256, der);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    Fingerprint::from_bytes(out)
}
