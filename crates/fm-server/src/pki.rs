//! CA nội bộ: tạo lần chạy đầu, cấp chứng chỉ server và ký chứng chỉ client.
//!
//! Có hai CA trong `<data>/ca/`:
//! - `ca.crt`/`ca.key` (ed25519): kênh agent ở cổng 8443 — chứng chỉ server và
//!   chứng chỉ client của máy trạm.
//! - `web-ca.crt`/`web-ca.key` (ECDSA P-256): chỉ cấp chứng chỉ cho trang quản lý
//!   ở cổng 443, vì trình duyệt không nhận chứng chỉ ed25519.
//!
//! Khóa riêng của CA có quyền 0600 và không bao giờ được ghi log.

use std::fs;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, bail};
use fm_proto::Fingerprint;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, PKCS_ED25519, SerialNumber, SignatureAlgorithm,
};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::{Duration, OffsetDateTime};

/// Hạn của CA. Mất hoặc hết hạn CA thì phải đăng ký lại mọi máy.
const CA_VALIDITY: Duration = Duration::days(20 * 365);
/// Hạn chứng chỉ server. Chứng chỉ này được cấp lại mỗi lần server khởi động.
const SERVER_CERT_VALIDITY: Duration = Duration::days(365);
/// Hạn chứng chỉ client của máy trạm.
pub const CLIENT_CERT_VALIDITY: Duration = Duration::days(365);
/// Lùi `not_before` một chút để chịu được đồng hồ lệch giữa các máy.
const CLOCK_SKEW: Duration = Duration::hours(1);

/// Loại CA: tên file, thuật toán khóa và tên hiển thị.
struct CaKind {
    cert_file: &'static str,
    key_file: &'static str,
    alg: &'static SignatureAlgorithm,
    common_name: &'static str,
}

const AGENT_CA: CaKind = CaKind {
    cert_file: "ca.crt",
    key_file: "ca.key",
    alg: &PKCS_ED25519,
    common_name: "fm-server internal CA",
};

/// File chứng chỉ CA web; admin import file này vào trình duyệt.
pub const WEB_CA_CERT_FILE: &str = "web-ca.crt";

const WEB_CA: CaKind = CaKind {
    cert_file: WEB_CA_CERT_FILE,
    key_file: "web-ca.key",
    alg: &PKCS_ECDSA_P256_SHA256,
    common_name: "fm-server web CA",
};

/// SHA-256 của một chứng chỉ DER.
pub fn fingerprint(der: &[u8]) -> Fingerprint {
    let digest = ring::digest::digest(&ring::digest::SHA256, der);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    Fingerprint::from_bytes(out)
}

/// Sinh `N` byte ngẫu nhiên an toàn.
pub fn random_bytes<const N: usize>() -> anyhow::Result<[u8; N]> {
    let mut buf = [0u8; N];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| anyhow::anyhow!("system random generator failed"))?;
    Ok(buf)
}

fn random_serial() -> anyhow::Result<SerialNumber> {
    let mut bytes = random_bytes::<16>()?;
    // Giữ số serial dương trong DER.
    bytes[0] &= 0x7f;
    Ok(SerialNumber::from_slice(&bytes))
}

pub struct Ca {
    alg: &'static SignatureAlgorithm,
    cert_pem: String,
    cert_der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ca")
            .field("fingerprint", &self.fingerprint().to_string())
            .finish_non_exhaustive()
    }
}

impl Ca {
    /// CA của kênh agent (ed25519) trong `dir`; nếu chưa có thì tạo mới.
    pub fn load_or_create(dir: &Path, now: OffsetDateTime) -> anyhow::Result<Self> {
        Self::load_or_create_kind(dir, now, &AGENT_CA)
    }

    /// CA cho trang quản lý (ECDSA P-256) trong `dir`; nếu chưa có thì tạo mới.
    pub fn load_or_create_web(dir: &Path, now: OffsetDateTime) -> anyhow::Result<Self> {
        Self::load_or_create_kind(dir, now, &WEB_CA)
    }

    fn load_or_create_kind(dir: &Path, now: OffsetDateTime, kind: &CaKind) -> anyhow::Result<Self> {
        let cert_path = dir.join(kind.cert_file);
        let key_path = dir.join(kind.key_file);
        match (cert_path.exists(), key_path.exists()) {
            (true, true) => Self::load(&cert_path, &key_path, kind),
            (false, false) => {
                create_private_dir(dir)?;
                let ca = Self::generate(now, kind)?;
                write_new_file(&key_path, ca.issuer.key().serialize_pem().as_bytes(), true)?;
                write_new_file(&cert_path, ca.cert_pem.as_bytes(), false)?;
                tracing::info!(
                    name = kind.common_name,
                    fingerprint = %ca.fingerprint(),
                    "created CA"
                );
                Ok(ca)
            }
            _ => bail!(
                "only one of {} and {} exists; restore the CA from backup",
                cert_path.display(),
                key_path.display()
            ),
        }
    }

    fn load(cert_path: &Path, key_path: &Path, kind: &CaKind) -> anyhow::Result<Self> {
        let cert_pem = fs::read_to_string(cert_path)
            .with_context(|| format!("read {}", cert_path.display()))?;
        let key_pem =
            fs::read_to_string(key_path).with_context(|| format!("read {}", key_path.display()))?;
        let key = KeyPair::from_pem(&key_pem).context("parse CA key")?;
        if key.algorithm() != kind.alg {
            bail!("{} has an unexpected key algorithm", key_path.display());
        }
        let cert_der = pem_to_der(&cert_pem).context("parse CA certificate")?;
        let issuer = Issuer::from_ca_cert_der(&cert_der, key).context("load CA certificate")?;
        Ok(Self {
            alg: kind.alg,
            cert_pem,
            cert_der,
            issuer,
        })
    }

    fn generate(now: OffsetDateTime, kind: &CaKind) -> anyhow::Result<Self> {
        let key = KeyPair::generate_for(kind.alg)?;
        let mut params = CertificateParams::default();
        params.distinguished_name = dn(kind.common_name);
        // Chỉ ký chứng chỉ lá, không ký CA con.
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.not_before = now - CLOCK_SKEW;
        params.not_after = now + CA_VALIDITY;
        params.serial_number = Some(random_serial()?);
        let cert = params.self_signed(&key)?;
        Ok(Self {
            alg: kind.alg,
            cert_pem: cert.pem(),
            cert_der: cert.der().clone(),
            issuer: Issuer::new(params, key),
        })
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn cert_der(&self) -> &CertificateDer<'static> {
        &self.cert_der
    }

    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint(&self.cert_der)
    }

    /// Cấp chứng chỉ server mới cho các tên/IP trong `names`.
    /// Trả về chuỗi [server, CA] và khóa riêng, dùng thẳng cho rustls.
    pub fn issue_server_cert(
        &self,
        names: &[String],
        now: OffsetDateTime,
    ) -> anyhow::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        if names.is_empty() {
            bail!("server certificate needs at least one name");
        }
        // Khóa của chứng chỉ server cùng thuật toán với CA.
        let key = KeyPair::generate_for(self.alg)?;
        // `new` tự phân biệt tên DNS và địa chỉ IP.
        let mut params = CertificateParams::new(names.to_vec())?;
        params.distinguished_name = dn(&names[0]);
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = now - CLOCK_SKEW;
        params.not_after = now + SERVER_CERT_VALIDITY;
        params.serial_number = Some(random_serial()?);
        params.use_authority_key_identifier_extension = true;
        let cert = params.signed_by(&key, &self.issuer)?;
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        Ok((vec![cert.der().clone(), self.cert_der.clone()], key_der))
    }

    /// Ký chứng chỉ client cho máy `machine_id` từ CSR của agent.
    ///
    /// Chỉ lấy khóa công khai từ CSR; mọi trường khác (tên, hạn, cờ CA,
    /// mục đích dùng) do server tự đặt, nên agent không thể xin chứng chỉ CA
    /// hay chứng chỉ server.
    pub fn sign_client_csr(
        &self,
        csr_pem: &str,
        machine_id: i64,
        now: OffsetDateTime,
    ) -> Result<rcgen::Certificate, CsrError> {
        let csr = CertificateSigningRequestParams::from_pem(csr_pem).map_err(CsrError::Parse)?;
        if csr.public_key.algorithm() != &PKCS_ED25519 {
            return Err(CsrError::KeyAlgorithm);
        }
        let mut params = CertificateParams::default();
        params.distinguished_name = dn(&format!("fm-machine-{machine_id}"));
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.not_before = now - CLOCK_SKEW;
        params.not_after = now + CLIENT_CERT_VALIDITY;
        params.serial_number = Some(random_serial().map_err(CsrError::Internal)?);
        params.use_authority_key_identifier_extension = true;
        params
            .signed_by(&csr.public_key, &self.issuer)
            .map_err(|e| CsrError::Internal(e.into()))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CsrError {
    #[error("invalid CSR: {0}")]
    Parse(rcgen::Error),
    #[error("CSR key must be ed25519")]
    KeyAlgorithm,
    #[error(transparent)]
    Internal(anyhow::Error),
}

fn dn(common_name: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    dn
}

fn pem_to_der(pem: &str) -> anyhow::Result<CertificateDer<'static>> {
    use rustls::pki_types::pem::PemObject;
    Ok(CertificateDer::from_pem_slice(pem.as_bytes())?)
}

fn create_private_dir(dir: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Ghi file mới (lỗi nếu đã tồn tại). `private` = quyền 0600 trên Unix.
fn write_new_file(path: &Path, data: &[u8], private: bool) -> anyhow::Result<()> {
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
