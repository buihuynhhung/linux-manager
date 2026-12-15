#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use fm_proto::{EnrollRequest, Hostname, TokenSecret};
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};

pub const NOW: i64 = 1_765_790_000;

pub fn now_dt() -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp(NOW).unwrap()
}

/// Thư mục tạm riêng cho mỗi test, tự xóa khi drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let rand: [u8; 8] = fm_server::pki::random_bytes().unwrap();
        let dir =
            std::env::temp_dir().join(format!("fm-test-{tag}-{}", fm_proto::hex::encode(&rand)));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn ed25519_csr(params: CertificateParams) -> String {
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    params.serialize_request(&key).unwrap().pem().unwrap()
}

pub fn request(secret: &TokenSecret, csr_pem: String) -> EnrollRequest {
    EnrollRequest {
        token: secret.clone(),
        hostname: Hostname::new("ws-test".into()).unwrap(),
        csr_pem,
    }
}
