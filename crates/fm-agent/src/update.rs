//! Tự cập nhật agent (bước 3.3).
//!
//! `welcome` có thể báo server đang phát gói agent đã ký ([`AgentUpdate`]).
//! Nếu bản đó mới hơn bản đang chạy, agent:
//!
//! 1. tải `fm-agent.deb.sig` qua kênh mTLS tới server, kiểm tra chữ ký ed25519
//!    bằng khóa công khai nhúng sẵn trong binary (`deploy/agent-update.pub`);
//! 2. chỉ nhận phiên bản trong file chữ ký nếu lớn hơn bản đang chạy (không
//!    hạ cấp được);
//! 3. ghi lần thử vào `update.attempt` (mỗi phiên bản tối đa một lần trong 24
//!    giờ, phòng gói lỗi làm agent cài đi cài lại);
//! 4. tải `fm-agent.deb`, so SHA-256 với file chữ ký;
//! 5. chờ khóa dpkg, `dpkg -i` (qua trait [`System`], không chạy cùng lúc với
//!    update/reboot/shutdown), rồi báo cho `main` thoát để systemd
//!    (`Restart=always`) chạy binary mới.
//!
//! Server không giữ khóa ký: chiếm được server cũng không đẩy được gói lạ.
//! Chưa có khóa công khai thì không bao giờ tự cập nhật.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use fm_proto::update::{MANIFEST_MAX_BYTES, parse_public_key};
use fm_proto::{AgentUpdate, AgentVersion, SignedManifest};
use ring::signature::{ED25519, UnparsedPublicKey};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::time::{Instant, sleep};

use crate::actions::DPKG_LOCK_WAIT;
use crate::system::{Prog, Run, System};
use crate::unix_now;

/// Khóa công khai nhúng lúc build.
pub const EMBEDDED_PUBLIC_KEY: &str = include_str!("../../../deploy/agent-update.pub");
pub const SIG_PATH: &str = "/download/fm-agent.deb.sig";
pub const DEB_PATH: &str = "/download/fm-agent.deb";
/// Giống giới hạn phía server.
pub const DEB_MAX_BYTES: usize = 64 * 1024 * 1024;
/// Mỗi phiên bản chỉ thử lại sau chừng này.
pub const RETRY_AFTER_S: i64 = 24 * 3600;
pub const ATTEMPT_FILE: &str = "update.attempt";
const DEB_FILE: &str = "fm-agent-update.deb";
const DPKG_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const DPKG_LOCK_POLL: Duration = Duration::from_secs(5);

/// Tải file từ server qua kênh mTLS (bản thật ở [`crate::connection::Connector`]).
pub trait Fetch: Send + Sync + 'static {
    fn get(
        &self,
        path: &'static str,
        max_bytes: usize,
    ) -> impl Future<Output = anyhow::Result<Vec<u8>>> + Send;
}

/// Khóa công khai nhúng sẵn; `None` nếu chưa có khóa (lỗi định dạng cũng coi
/// như không có, kèm log).
pub fn embedded_public_key() -> Option<[u8; 32]> {
    match parse_public_key(EMBEDDED_PUBLIC_KEY) {
        Ok(k) => k,
        Err(err) => {
            tracing::error!(error = %err, "embedded update public key is invalid");
            None
        }
    }
}

pub struct Updater<S, F> {
    pub system: S,
    pub fetch: F,
    pub public_key: Option<[u8; 32]>,
    pub current: AgentVersion,
    /// `/var/lib/fm-agent`.
    pub state_dir: PathBuf,
    /// Khóa chung với hàng đợi lệnh: không cài lúc update/reboot đang chạy.
    pub busy: Arc<Mutex<()>>,
}

/// Kết quả một lần xét bản mới.
#[derive(Debug, PartialEq, Eq)]
pub enum Applied {
    /// Đã cài bản mới; agent cần khởi động lại.
    Installed(AgentVersion),
    /// Không làm gì (không mới hơn, chưa có khóa, vừa thử gần đây).
    Skipped(&'static str),
}

impl<S: System, F: Fetch> Updater<S, F> {
    fn attempt_path(&self) -> PathBuf {
        self.state_dir.join(ATTEMPT_FILE)
    }

    /// Đã thử phiên bản này trong 24 giờ qua.
    fn tried_recently(&self, version: AgentVersion, now: i64) -> bool {
        let Ok(text) = std::fs::read_to_string(self.attempt_path()) else {
            return false;
        };
        let mut it = text.split_whitespace();
        let v = it.next().and_then(|v| v.parse::<AgentVersion>().ok());
        let ts = it.next().and_then(|t| t.parse::<i64>().ok());
        matches!((v, ts), (Some(v), Some(ts)) if v == version && now - ts < RETRY_AFTER_S && ts <= now)
    }

    fn record_attempt(&self, version: AgentVersion, now: i64) -> anyhow::Result<()> {
        write_synced(
            &self.attempt_path(),
            format!("{version} {now}\n").as_bytes(),
        )
    }

    /// Xét một thông báo bản mới. Lỗi nghĩa là không cài gì.
    pub async fn consider(&self, offer: &AgentUpdate) -> anyhow::Result<Applied> {
        let Some(key) = self.public_key else {
            return Ok(Applied::Skipped("no update public key in this build"));
        };
        if offer.version <= self.current {
            return Ok(Applied::Skipped("not newer"));
        }
        let now = unix_now();
        if self.tried_recently(offer.version, now) {
            return Ok(Applied::Skipped("tried in the last 24 hours"));
        }

        let raw = self.fetch.get(SIG_PATH, MANIFEST_MAX_BYTES).await?;
        let text = String::from_utf8(raw).context("signature file is not text")?;
        let manifest = SignedManifest::parse(&text)?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(manifest.message().as_bytes(), &manifest.signature)
            .map_err(|_| anyhow::anyhow!("bad signature on agent package"))?;
        ensure!(
            manifest.version > self.current,
            "signed version {} is not newer than {}",
            manifest.version,
            self.current
        );
        if manifest.version != offer.version && self.tried_recently(manifest.version, now) {
            return Ok(Applied::Skipped("tried in the last 24 hours"));
        }
        self.record_attempt(manifest.version, now)
            .context("cannot record update attempt")?;

        let deb = self.fetch.get(DEB_PATH, DEB_MAX_BYTES).await?;
        let digest = ring::digest::digest(&ring::digest::SHA256, &deb);
        ensure!(
            digest.as_ref() == manifest.sha256.0.as_slice(),
            "downloaded package does not match the signed SHA-256"
        );
        let path = self.state_dir.join(DEB_FILE);
        write_synced(&path, &deb).with_context(|| format!("write {}", path.display()))?;
        let result = self.install(&path, manifest.version).await;
        let _ = std::fs::remove_file(&path);
        result
    }

    async fn install(&self, path: &Path, version: AgentVersion) -> anyhow::Result<Applied> {
        let _busy = self.busy.lock().await;
        let start = Instant::now();
        while self.system.dpkg_locked() {
            if start.elapsed() >= DPKG_LOCK_WAIT {
                bail!("dpkg is still locked after 10 minutes");
            }
            sleep(DPKG_LOCK_POLL).await;
        }
        let path = path.to_str().context("non-UTF-8 state directory")?;
        let run = Run::new(Prog::Dpkg, &["--force-confold", "-i", path], DPKG_TIMEOUT)
            .env("DEBIAN_FRONTEND", "noninteractive");
        tracing::info!(%version, "installing agent update");
        let out = self.system.run(&run).await?;
        if !out.success() {
            let tail: String = out
                .text
                .chars()
                .rev()
                .take(2000)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            bail!("dpkg -i failed (exit {:?}): {tail}", out.code);
        }
        tracing::info!(%version, "agent update installed; restarting");
        Ok(Applied::Installed(version))
    }
}

/// Ghi file rồi `fsync` (quyền 0600).
fn write_synced(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

/// Lối gửi thông báo bản mới từ phiên WebSocket tới task cập nhật.
#[derive(Debug, Clone)]
pub struct UpdateHandle {
    tx: mpsc::UnboundedSender<AgentUpdate>,
}

impl UpdateHandle {
    pub fn offer(&self, offer: AgentUpdate) {
        let _ = self.tx.send(offer);
    }

    /// Bản không làm gì (test, hoặc build không tự cập nhật).
    pub fn disabled() -> Self {
        let (tx, _) = mpsc::unbounded_channel();
        Self { tx }
    }
}

/// Chạy task cập nhật. Trả handle để báo bản mới, và kênh báo cho `main` khi
/// đã cài xong bản mới (agent cần thoát để systemd chạy binary mới).
pub fn spawn<S: System, F: Fetch>(
    updater: Updater<S, F>,
) -> (UpdateHandle, oneshot::Receiver<AgentVersion>) {
    let (tx, mut rx) = mpsc::unbounded_channel::<AgentUpdate>();
    let (done_tx, done_rx) = oneshot::channel();
    tokio::spawn(async move {
        while let Some(mut offer) = rx.recv().await {
            // Nhiều lần nối lại liên tiếp: chỉ xét thông báo mới nhất.
            while let Ok(newer) = rx.try_recv() {
                offer = newer;
            }
            match updater.consider(&offer).await {
                Ok(Applied::Installed(v)) => {
                    let _ = done_tx.send(v);
                    return;
                }
                Ok(Applied::Skipped(why)) => {
                    tracing::debug!(offered = %offer.version, why, "agent update skipped");
                }
                Err(err) => tracing::error!(
                    offered = %offer.version,
                    error = %format!("{err:#}"),
                    "agent update failed"
                ),
            }
        }
    });
    (UpdateHandle { tx }, done_rx)
}
