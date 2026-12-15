//! `fm-agent enroll`: sinh khóa ed25519 trên máy, gửi CSR kèm token, lưu
//! chứng chỉ và CA server. Khóa riêng không bao giờ rời khỏi máy.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use fm_proto::{EnrollRequest, EnrollResponse, EnrollToken, Hostname};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::header::{CONTENT_TYPE, HOST};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ED25519};
use rustls::pki_types::ServerName;
use rustls::pki_types::pem::PemObject;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::config::{AgentConfig, CA_FILE, CERT_FILE, CONFIG_FILE, KEY_FILE};
use crate::pinned::PinnedCaVerifier;
use crate::{crypto_provider, fingerprint};

const ENROLL_TIMEOUT: Duration = Duration::from_secs(30);
const RESPONSE_LIMIT: usize = 64 * 1024;

#[derive(Debug)]
pub struct EnrollOptions {
    /// `host:port` của gateway.
    pub server: String,
    pub token: EnrollToken,
    pub config_dir: PathBuf,
    pub hostname: Hostname,
}

/// Đăng ký máy với server và ghi cấu hình vào `config_dir`.
pub async fn enroll(opts: &EnrollOptions) -> anyhow::Result<i64> {
    let config_path = opts.config_dir.join(CONFIG_FILE);
    if config_path.exists() {
        bail!(
            "already enrolled ({} exists); remove {} to enroll again",
            config_path.display(),
            opts.config_dir.display()
        );
    }

    let key = KeyPair::generate_for(&PKCS_ED25519)?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, opts.hostname.as_str());
    params.distinguished_name = dn;
    let csr_pem = params.serialize_request(&key)?.pem()?;

    let req = EnrollRequest {
        token: opts.token.secret.clone(),
        hostname: opts.hostname.clone(),
        csr_pem,
    };
    let resp = tokio::time::timeout(ENROLL_TIMEOUT, post_enroll(opts, &req))
        .await
        .context("enroll timed out")??;

    // Kiểm tra lại CA nhận được khớp fingerprint trong token trước khi ghim.
    let ca_der = rustls::pki_types::CertificateDer::from_pem_slice(resp.ca_pem.as_bytes())
        .context("server returned an invalid CA certificate")?;
    if fingerprint(&ca_der) != opts.token.ca_fingerprint {
        bail!("server returned a CA that does not match the enroll token");
    }
    rustls::pki_types::CertificateDer::from_pem_slice(resp.cert_pem.as_bytes())
        .context("server returned an invalid client certificate")?;

    write_files(opts, &key, &resp)?;
    Ok(resp.machine_id)
}

/// Tách `host:port`, chấp nhận IPv6 trong ngoặc vuông.
pub(crate) fn split_host_port(server: &str) -> anyhow::Result<(&str, u16)> {
    let (host, port) = server
        .rsplit_once(':')
        .with_context(|| format!("server must be host:port, got {server:?}"))?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let port = port
        .parse()
        .with_context(|| format!("invalid port in {server:?}"))?;
    if host.is_empty() {
        bail!("server must be host:port, got {server:?}");
    }
    Ok((host, port))
}

async fn post_enroll(opts: &EnrollOptions, req: &EnrollRequest) -> anyhow::Result<EnrollResponse> {
    let (host, port) = split_host_port(&opts.server)?;
    let server_name = ServerName::try_from(host.to_owned())
        .with_context(|| format!("invalid server name {host:?}"))?;

    let provider = crypto_provider();
    let verifier = PinnedCaVerifier::new(opts.token.ca_fingerprint, provider.clone());
    let tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous() // chỉ để cài verifier ghim CA ở trên, không phải tắt kiểm tra
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();

    let tcp = TcpStream::connect((host, port))
        .await
        .with_context(|| format!("connect to {}", opts.server))?;
    let tls = TlsConnector::from(Arc::new(tls_config))
        .connect(server_name, tcp)
        .await
        .context("TLS handshake failed (is the CA fingerprint in the token correct?)")?;

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
    let conn_task = tokio::spawn(conn);

    let body = serde_json::to_vec(req)?;
    let request = Request::post("/enroll")
        .header(HOST, &opts.server)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))?;
    let response = sender.send_request(request).await?;
    let status = response.status();
    let bytes = Limited::new(response.into_body(), RESPONSE_LIMIT)
        .collect()
        .await
        .map_err(|e| anyhow::anyhow!("read response: {e}"))?
        .to_bytes();
    conn_task.abort();

    match status {
        StatusCode::OK => Ok(serde_json::from_slice(&bytes).context("parse enroll response")?),
        StatusCode::FORBIDDEN => {
            bail!("server rejected the token (unknown, already used or expired)")
        }
        other => bail!("enroll failed: server returned {other}"),
    }
}

fn write_files(opts: &EnrollOptions, key: &KeyPair, resp: &EnrollResponse) -> anyhow::Result<()> {
    let dir = &opts.config_dir;
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    }

    let config = AgentConfig {
        server: opts.server.clone(),
        ca_file: dir.join(CA_FILE),
        cert_file: dir.join(CERT_FILE),
        key_file: dir.join(KEY_FILE),
    };
    write_file(&config.key_file, key.serialize_pem().as_bytes(), true)?;
    write_file(&config.cert_file, resp.cert_pem.as_bytes(), false)?;
    write_file(&config.ca_file, resp.ca_pem.as_bytes(), false)?;
    // Ghi config cuối cùng: có config.toml nghĩa là enroll đã hoàn tất.
    write_file(&dir.join(CONFIG_FILE), config.to_toml()?.as_bytes(), false)?;
    Ok(())
}

/// Ghi đè file. `private` = quyền 0600 trên Unix (đặt từ lúc tạo file).
fn write_file(path: &Path, data: &[u8], private: bool) -> anyhow::Result<()> {
    if path.exists() {
        // Xóa file cũ để quyền của file mới được đặt đúng ngay từ đầu.
        fs::remove_file(path).with_context(|| format!("remove {}", path.display()))?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = opts
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::split_host_port;

    #[test]
    fn host_port_parsing() {
        assert_eq!(
            split_host_port("fm.cba-ops:8443").unwrap(),
            ("fm.cba-ops", 8443)
        );
        assert_eq!(
            split_host_port("10.8.0.1:8443").unwrap(),
            ("10.8.0.1", 8443)
        );
        assert_eq!(split_host_port("[::1]:8443").unwrap(), ("::1", 8443));
        assert!(split_host_port("fm.cba-ops").is_err());
        assert!(split_host_port(":8443").is_err());
        assert!(split_host_port("host:99999").is_err());
    }
}
