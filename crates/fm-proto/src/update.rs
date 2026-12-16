//! Tự cập nhật agent (bước 3.3): phiên bản agent, thông báo có bản mới trong
//! `welcome`, và file chữ ký `fm-agent.deb.sig`.
//!
//! File chữ ký là văn bản ASCII:
//!
//! ```text
//! fm-agent-update v1
//! version 0.2.0
//! sha256 <64 hex của file .deb>
//! signature <128 hex: chữ ký ed25519>
//! ```
//!
//! Chữ ký ed25519 phủ đúng ba dòng đầu (kể cả ký tự xuống dòng cuối mỗi
//! dòng), nên phiên bản và SHA-256 của gói không sửa được mà không làm hỏng
//! chữ ký. Crate này chỉ đọc/ghi định dạng; ký và kiểm tra chữ ký nằm ở
//! `xtask` (ring) và `fm-agent` (ring).

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::hex;

const MAGIC: &str = "fm-agent-update v1";
/// File chữ ký thật khoảng 250 byte.
pub const MANIFEST_MAX_BYTES: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpdateError {
    #[error("version must be MAJOR.MINOR.PATCH (numbers only)")]
    InvalidVersion,
    #[error("signature file is malformed: {0}")]
    Malformed(&'static str),
}

/// Phiên bản agent `MAJOR.MINOR.PATCH`, so sánh theo số. Chỉ nhận số (không có
/// hậu tố `-rc1`…) để so sánh không mơ hồ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AgentVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl AgentVersion {
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl Ord for AgentVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch))
    }
}

impl PartialOrd for AgentVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for AgentVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl FromStr for AgentVersion {
    type Err = UpdateError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut parts = s.split('.');
        let mut num = || -> Result<u32, UpdateError> {
            let p = parts.next().ok_or(UpdateError::InvalidVersion)?;
            // Không nhận dấu `+`, khoảng trắng hay số 0 thừa ở đầu.
            if p.is_empty()
                || p.len() > 9
                || !p.bytes().all(|b| b.is_ascii_digit())
                || (p.len() > 1 && p.starts_with('0'))
            {
                return Err(UpdateError::InvalidVersion);
            }
            p.parse().map_err(|_| UpdateError::InvalidVersion)
        };
        let v = Self::new(num()?, num()?, num()?);
        if parts.next().is_some() {
            return Err(UpdateError::InvalidVersion);
        }
        Ok(v)
    }
}

impl TryFrom<String> for AgentVersion {
    type Error = UpdateError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<AgentVersion> for String {
    fn from(v: AgentVersion) -> Self {
        v.to_string()
    }
}

/// SHA-256 của gói `.deb`, trên dây là 64 ký tự hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PackageHash(pub [u8; 32]);

impl fmt::Display for PackageHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(&self.0))
    }
}

impl FromStr for PackageHash {
    type Err = UpdateError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        hex::decode_array(s)
            .map(Self)
            .ok_or(UpdateError::Malformed("sha256 must be 64 hex characters"))
    }
}

impl TryFrom<String> for PackageHash {
    type Error = UpdateError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<PackageHash> for String {
    fn from(h: PackageHash) -> Self {
        h.to_string()
    }
}

/// Server có gói agent đã ký: gửi trong `welcome`. Chỉ là gợi ý để agent biết
/// nên tải; agent luôn kiểm tra chữ ký và phiên bản trong file `.sig`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentUpdate {
    pub version: AgentVersion,
    pub sha256: PackageHash,
}

/// Khóa công khai ed25519 trong file `deploy/agent-update.pub`: bỏ dòng trống
/// và dòng bắt đầu bằng `#`, còn lại tối đa một dòng 64 ký tự hex. `Ok(None)`
/// khi chưa có khóa.
pub fn parse_public_key(text: &str) -> Result<Option<[u8; 32]>, UpdateError> {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let Some(line) = lines.next() else {
        return Ok(None);
    };
    if lines.next().is_some() {
        return Err(UpdateError::Malformed("more than one public key"));
    }
    hex::decode_array(line)
        .map(Some)
        .ok_or(UpdateError::Malformed(
            "public key must be 64 hex characters",
        ))
}

/// Nội dung file `fm-agent.deb.sig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedManifest {
    pub version: AgentVersion,
    pub sha256: PackageHash,
    pub signature: [u8; 64],
}

impl SignedManifest {
    /// Phần được ký: ba dòng đầu của file.
    pub fn signed_text(version: AgentVersion, sha256: &PackageHash) -> String {
        format!("{MAGIC}\nversion {version}\nsha256 {sha256}\n")
    }

    pub fn message(&self) -> String {
        Self::signed_text(self.version, &self.sha256)
    }

    /// Toàn bộ file.
    pub fn to_text(&self) -> String {
        format!(
            "{}signature {}\n",
            self.message(),
            hex::encode(&self.signature)
        )
    }

    pub fn parse(text: &str) -> Result<Self, UpdateError> {
        if text.len() > MANIFEST_MAX_BYTES {
            return Err(UpdateError::Malformed("too large"));
        }
        let mut lines = text.lines();
        if lines.next() != Some(MAGIC) {
            return Err(UpdateError::Malformed("unknown format"));
        }
        let mut field = |name: &'static str| -> Result<&str, UpdateError> {
            lines
                .next()
                .and_then(|l| l.strip_prefix(name))
                .and_then(|l| l.strip_prefix(' '))
                .ok_or(UpdateError::Malformed(name))
        };
        let version = field("version")?.parse()?;
        let sha256 = field("sha256")?.parse()?;
        let signature = hex::decode_array(field("signature")?).ok_or(UpdateError::Malformed(
            "signature must be 128 hex characters",
        ))?;
        if lines.any(|l| !l.is_empty()) {
            return Err(UpdateError::Malformed("trailing data"));
        }
        let m = Self {
            version,
            sha256,
            signature,
        };
        // Chỉ nhận dạng chuẩn (chữ thường, LF), để phần được ký là duy nhất.
        if m.to_text() != text {
            return Err(UpdateError::Malformed("not in canonical form"));
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn versions_compare_numerically() {
        let v: AgentVersion = "0.10.2".parse().unwrap();
        assert!(v > "0.9.9".parse().unwrap());
        assert!(v < "1.0.0".parse().unwrap());
        assert_eq!(v.to_string(), "0.10.2");
        for bad in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.x",
            "01.2.3",
            "1.2.3-rc1",
            " 1.2.3",
            "+1.2.3",
        ] {
            assert!(bad.parse::<AgentVersion>().is_err(), "{bad:?}");
        }
        let json = serde_json::to_string(&v).unwrap();
        assert_eq!(json, r#""0.10.2""#);
        assert!(serde_json::from_str::<AgentVersion>(r#""1.2""#).is_err());
    }

    #[test]
    fn manifest_round_trips_and_is_strict() {
        let m = SignedManifest {
            version: AgentVersion::new(0, 2, 0),
            sha256: PackageHash([0xab; 32]),
            signature: [7; 64],
        };
        let text = m.to_text();
        assert!(text.starts_with("fm-agent-update v1\nversion 0.2.0\nsha256 abab"));
        assert_eq!(SignedManifest::parse(&text).unwrap(), m);
        assert_eq!(
            m.message(),
            format!(
                "fm-agent-update v1\nversion 0.2.0\nsha256 {}\n",
                "ab".repeat(32)
            )
        );
        // Không chuẩn: CRLF, chữ hoa, dòng thừa, thiếu dòng.
        assert!(SignedManifest::parse(&text.replace('\n', "\r\n")).is_err());
        assert!(SignedManifest::parse(&text.replace("abab", "ABAB")).is_err());
        assert!(SignedManifest::parse(&format!("{text}extra\n")).is_err());
        assert!(SignedManifest::parse(&text.replace("version 0.2.0\n", "")).is_err());
        assert!(SignedManifest::parse("fm-agent-update v2\n").is_err());
        assert!(SignedManifest::parse(&"x".repeat(2000)).is_err());
    }

    #[test]
    fn public_key_file() {
        assert_eq!(parse_public_key("# only comments\n\n"), Ok(None));
        let k = "ab".repeat(32);
        assert_eq!(
            parse_public_key(&format!("# c\n  {k}\n")),
            Ok(Some([0xab; 32]))
        );
        assert!(parse_public_key("abcd\n").is_err());
        assert!(parse_public_key(&format!("{k}\n{k}\n")).is_err());
        assert_eq!(crate::hex::decode("0aff"), Some(vec![0x0a, 0xff]));
        assert_eq!(crate::hex::decode("0af"), None);
    }

    #[test]
    fn update_offer_on_the_wire() {
        let u = AgentUpdate {
            version: AgentVersion::new(1, 0, 0),
            sha256: PackageHash([1; 32]),
        };
        let json = serde_json::to_value(u).unwrap();
        assert_eq!(json["version"], "1.0.0");
        assert_eq!(json["sha256"], "01".repeat(32));
        assert!(
            serde_json::from_str::<AgentUpdate>(r#"{"version":"1.0.0","sha256":"zz"}"#).is_err()
        );
    }
}
