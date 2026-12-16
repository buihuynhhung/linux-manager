//! Gói `.deb` của agent, phát cho máy trạm tải về ở cổng 8443:
//!
//! - `GET /download/fm-agent.deb`
//! - `GET /download/fm-agent.deb.sha256` (định dạng của `sha256sum`)
//! - `GET /download/fm-agent.deb.sig` (chữ ký ed25519, xem
//!   [`fm_proto::update`]; 404 nếu gói chưa ký)
//!
//! Gói được đóng vào image server lúc build (`/dist/fm-agent.deb`, đổi bằng
//! `FM_AGENT_DEB`; chữ ký nằm cạnh, `<gói>.sig`) và nạp vào RAM khi server
//! khởi động. Không đăng nhập: máy chưa enroll cũng cần tải được, và gói
//! không chứa bí mật. Server không giữ khóa ký và không kiểm tra chữ ký (agent
//! kiểm tra bằng khóa công khai nhúng sẵn); server chỉ đọc phiên bản trong
//! file chữ ký để báo cho agent, và bỏ chữ ký không khớp SHA-256 của gói.

use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use fm_proto::{AgentUpdate, AgentVersion, SignedManifest};

pub const DOWNLOAD_PATH: &str = "/download/fm-agent.deb";
pub const SHA256_PATH: &str = "/download/fm-agent.deb.sha256";
pub const SIG_PATH: &str = "/download/fm-agent.deb.sig";
pub const FILE_NAME: &str = "fm-agent.deb";
/// Gói agent thật khoảng 3–5 MB; chặn file lạ quá lớn bị nạp vào RAM.
const MAX_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug)]
pub struct AgentPackage {
    bytes: axum::body::Bytes,
    sha256: String,
    /// Chữ ký của gói, nếu có và khớp SHA-256.
    manifest: Option<SignedManifest>,
}

impl AgentPackage {
    pub fn new(bytes: Vec<u8>) -> Self {
        let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
        Self {
            sha256: fm_proto::hex::encode(digest.as_ref()),
            bytes: bytes.into(),
            manifest: None,
        }
    }

    /// Gắn file chữ ký. Sai định dạng hoặc SHA-256 không khớp gói thì lỗi.
    pub fn set_signature(&mut self, text: &str) -> anyhow::Result<()> {
        let manifest = SignedManifest::parse(text)?;
        anyhow::ensure!(
            manifest.sha256.to_string() == self.sha256,
            "signature is for another package (sha256 {} != {})",
            manifest.sha256,
            self.sha256
        );
        self.manifest = Some(manifest);
        Ok(())
    }

    /// Bản mới để báo trong `welcome`; `None` nếu gói chưa ký.
    pub fn update_offer(&self) -> Option<AgentUpdate> {
        self.manifest.as_ref().map(|m| AgentUpdate {
            version: m.version,
            sha256: m.sha256,
        })
    }

    pub fn version(&self) -> Option<AgentVersion> {
        self.manifest.as_ref().map(|m| m.version)
    }

    /// Nạp gói từ `path`; `Ok(None)` nếu không có file (ví dụ chạy khi phát
    /// triển, không qua Docker).
    pub fn load(path: &Path) -> anyhow::Result<Option<Arc<Self>>> {
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow::anyhow!("read {}: {e}", path.display())),
        };
        anyhow::ensure!(
            meta.len() <= MAX_BYTES,
            "{} is larger than {MAX_BYTES} bytes",
            path.display()
        );
        let bytes =
            std::fs::read(path).map_err(|e| anyhow::anyhow!("read {}: {e}", path.display()))?;
        // File .deb là một archive `ar`.
        anyhow::ensure!(
            bytes.starts_with(b"!<arch>\n"),
            "{} is not a .deb file",
            path.display()
        );
        let mut pkg = Self::new(bytes);
        let mut sig_path = path.as_os_str().to_owned();
        sig_path.push(".sig");
        let sig_path = std::path::PathBuf::from(sig_path);
        match std::fs::read(&sig_path) {
            Ok(raw) => {
                let result = String::from_utf8(raw)
                    .map_err(|_| anyhow::anyhow!("not a text file"))
                    .and_then(|text| pkg.set_signature(&text));
                // Chữ ký hỏng: vẫn phát gói (cài tay được) nhưng không báo bản
                // mới cho agent.
                if let Err(err) = result {
                    tracing::error!(
                        path = %sig_path.display(),
                        error = %err,
                        "ignoring agent package signature"
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(anyhow::anyhow!("read {}: {e}", sig_path.display())),
        }
        Ok(Some(Arc::new(pkg)))
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn size(&self) -> usize {
        self.bytes.len()
    }
}

/// Câu trả lời cho `GET /download/fm-agent.deb`.
pub fn deb_response(pkg: Option<&AgentPackage>) -> Response {
    let Some(pkg) = pkg else {
        return (StatusCode::NOT_FOUND, "agent package is not available\n").into_response();
    };
    (
        [
            (
                header::CONTENT_TYPE,
                "application/vnd.debian.binary-package".to_owned(),
            ),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{FILE_NAME}\""),
            ),
            (header::CACHE_CONTROL, "no-cache".to_owned()),
        ],
        Body::from(pkg.bytes.clone()),
    )
        .into_response()
}

/// Câu trả lời cho `GET /download/fm-agent.deb.sig`.
pub fn sig_response(pkg: Option<&AgentPackage>) -> Response {
    match pkg.and_then(|p| p.manifest.as_ref()) {
        Some(m) => (
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            m.to_text(),
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "agent package is not signed\n").into_response(),
    }
}

/// Câu trả lời cho `GET /download/fm-agent.deb.sha256`: dùng được với
/// `sha256sum -c`.
pub fn sha256_response(pkg: Option<&AgentPackage>) -> Response {
    let Some(pkg) = pkg else {
        return (StatusCode::NOT_FOUND, "agent package is not available\n").into_response();
    };
    (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        format!("{}  {FILE_NAME}\n", pkg.sha256),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use http_body_util::BodyExt;

    async fn body(resp: Response) -> Vec<u8> {
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec()
    }

    #[tokio::test]
    async fn serves_the_package_and_its_checksum() {
        let pkg = AgentPackage::new(b"!<arch>\nhello".to_vec());
        // SHA-256 của chuỗi trên.
        let expected = fm_proto::hex::encode(
            ring::digest::digest(&ring::digest::SHA256, b"!<arch>\nhello").as_ref(),
        );
        assert_eq!(pkg.sha256(), expected);

        let resp = deb_response(Some(&pkg));
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()[header::CONTENT_DISPOSITION],
            "attachment; filename=\"fm-agent.deb\""
        );
        assert_eq!(body(resp).await, b"!<arch>\nhello");

        let resp = sha256_response(Some(&pkg));
        assert_eq!(
            String::from_utf8(body(resp).await).unwrap(),
            format!("{expected}  fm-agent.deb\n")
        );

        assert_eq!(deb_response(None).status(), StatusCode::NOT_FOUND);
        assert_eq!(sha256_response(None).status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn signature_must_match_the_package() {
        let mut pkg = AgentPackage::new(b"!<arch>\nhello".to_vec());
        assert_eq!(sig_response(Some(&pkg)).status(), StatusCode::NOT_FOUND);
        assert!(pkg.update_offer().is_none());
        let manifest = |sha: [u8; 32]| SignedManifest {
            version: AgentVersion::new(0, 2, 0),
            sha256: fm_proto::PackageHash(sha),
            signature: [5; 64],
        };
        // Chữ ký của gói khác: từ chối.
        assert!(pkg.set_signature(&manifest([0; 32]).to_text()).is_err());
        assert!(pkg.set_signature("garbage").is_err());
        assert!(pkg.update_offer().is_none());

        let mut sha = [0u8; 32];
        sha.copy_from_slice(
            ring::digest::digest(&ring::digest::SHA256, b"!<arch>\nhello").as_ref(),
        );
        let text = manifest(sha).to_text();
        pkg.set_signature(&text).unwrap();
        assert_eq!(pkg.version(), Some(AgentVersion::new(0, 2, 0)));
        assert_eq!(pkg.update_offer().unwrap().sha256.0, sha);
        let resp = sig_response(Some(&pkg));
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(String::from_utf8(body(resp).await).unwrap(), text);
    }

    #[test]
    fn load_checks_the_file() {
        let dir = std::env::temp_dir().join(format!("fm-pkg-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(
            AgentPackage::load(&dir.join("missing.deb"))
                .unwrap()
                .is_none()
        );
        let bad = dir.join("bad.deb");
        std::fs::write(&bad, b"not a deb").unwrap();
        assert!(AgentPackage::load(&bad).is_err());
        let good = dir.join("good.deb");
        std::fs::write(&good, b"!<arch>\ndata").unwrap();
        assert_eq!(AgentPackage::load(&good).unwrap().unwrap().size(), 12);
        // Chữ ký hỏng nằm cạnh: vẫn phát gói nhưng không báo bản mới.
        std::fs::write(dir.join("good.deb.sig"), b"not a signature").unwrap();
        let pkg = AgentPackage::load(&good).unwrap().unwrap();
        assert!(pkg.update_offer().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
