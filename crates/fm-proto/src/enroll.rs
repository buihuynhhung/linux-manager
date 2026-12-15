//! Đăng ký máy: token đăng ký và tin nhắn của `POST /enroll` (cổng 8443).
//!
//! Token admin đưa cho máy có dạng `<bí mật>.<fingerprint CA>`:
//! 32 ký tự hex bí mật (16 byte), dấu chấm, rồi 64 ký tự hex SHA-256 của
//! chứng chỉ CA nội bộ. Agent dùng fingerprint để kiểm tra server lúc enroll,
//! khi chưa có file CA. Chỉ phần bí mật được gửi lên server.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::{ProtoError, hex};

/// Phần bí mật của token đăng ký. `Debug` không in giá trị.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TokenSecret([u8; 16]);

impl TokenSecret {
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for TokenSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenSecret(<redacted>)")
    }
}

impl TryFrom<String> for TokenSecret {
    type Error = ProtoError;
    fn try_from(v: String) -> Result<Self, Self::Error> {
        hex::decode_array(&v)
            .map(Self)
            .ok_or(ProtoError::InvalidToken)
    }
}

impl From<TokenSecret> for String {
    fn from(v: TokenSecret) -> Self {
        hex::encode(&v.0)
    }
}

/// SHA-256 của chứng chỉ (DER).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(&self.0))
    }
}

impl FromStr for Fingerprint {
    type Err = ProtoError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        hex::decode_array(s)
            .map(Self)
            .ok_or(ProtoError::InvalidFingerprint)
    }
}

/// Token đầy đủ mà admin copy sang máy trạm.
#[derive(Clone, PartialEq, Eq)]
pub struct EnrollToken {
    pub secret: TokenSecret,
    pub ca_fingerprint: Fingerprint,
}

impl fmt::Debug for EnrollToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollToken")
            .field("secret", &self.secret)
            .field("ca_fingerprint", &self.ca_fingerprint)
            .finish()
    }
}

impl fmt::Display for EnrollToken {
    /// In token đầy đủ, kể cả bí mật: chỉ dùng để đưa cho admin, không ghi log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", hex::encode(&self.secret.0), self.ca_fingerprint)
    }
}

impl FromStr for EnrollToken {
    type Err = ProtoError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (secret, fp) = s.trim().split_once('.').ok_or(ProtoError::InvalidToken)?;
        Ok(Self {
            secret: TokenSecret::try_from(secret.to_owned())?,
            ca_fingerprint: fp.parse().map_err(|_| ProtoError::InvalidToken)?,
        })
    }
}

/// Thân của `POST /enroll`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub token: TokenSecret,
    pub hostname: Hostname,
    /// CSR dạng PEM, khóa ed25519 sinh trên máy trạm.
    pub csr_pem: String,
}

impl fmt::Debug for EnrollRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollRequest")
            .field("token", &self.token)
            .field("hostname", &self.hostname)
            .finish_non_exhaustive()
    }
}

/// Trả về khi enroll thành công.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub machine_id: i64,
    /// Chứng chỉ client, hạn 1 năm.
    pub cert_pem: String,
    /// CA nội bộ của server; agent ghim CA này cho các lần kết nối sau.
    pub ca_pem: String,
}

/// Tên máy: 1–253 ký tự, chỉ gồm chữ, số, `-`, `.`, `_`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Hostname(String);

impl Hostname {
    pub const MAX_LEN: usize = 253;

    pub fn new(name: String) -> Result<Self, ProtoError> {
        let ok_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_');
        if name.is_empty() || name.len() > Self::MAX_LEN || !name.chars().all(ok_char) {
            return Err(ProtoError::InvalidHostname);
        }
        Ok(Self(name))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Hostname {
    type Error = ProtoError;
    fn try_from(v: String) -> Result<Self, Self::Error> {
        Self::new(v)
    }
}

impl From<Hostname> for String {
    fn from(v: Hostname) -> Self {
        v.0
    }
}
