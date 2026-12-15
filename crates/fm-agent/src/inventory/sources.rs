//! Các nguồn dữ liệu inventory, mỗi nguồn sau một trait để test bằng bản giả
//! hoặc file mẫu. Bản thật đọc máy đang chạy; không bản nào ghi gì vào hệ thống.

use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, bail};
use fm_proto::{NetIface, Package};

use crate::metrics::reportable_ip;

/// Đọc file văn bản trên máy: `/sys/class/dmi/id/*`, `/etc/os-release`,
/// `/proc/*`, `/var/lib/dpkg/status`, `/var/run/reboot-required`.
pub trait Files: Send + Sync + 'static {
    /// Nội dung file theo đường dẫn tuyệt đối; `None` nếu file không tồn tại.
    fn read(&self, path: &str) -> io::Result<Option<String>>;
}

/// Đọc file dưới một thư mục gốc: `/` khi chạy thật, thư mục mẫu trong test.
#[derive(Debug, Clone)]
pub struct RootFs {
    root: PathBuf,
}

impl RootFs {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn system() -> Self {
        Self::new("/")
    }
}

impl Files for RootFs {
    fn read(&self, path: &str) -> io::Result<Option<String>> {
        let full = self.root.join(path.trim_start_matches('/'));
        match std::fs::read(&full) {
            // Mô tả gói cũ đôi khi không phải UTF-8; chỉ cần tên và phiên bản.
            Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }
}

/// Card mạng: tên, MAC, IP.
pub trait NetworkSource: Send + Sync {
    fn interfaces(&self) -> anyhow::Result<Vec<NetIface>>;
}

/// Đọc card mạng qua `sysinfo` (netlink).
#[derive(Debug, Default)]
pub struct SysinfoNetwork;

impl NetworkSource for SysinfoNetwork {
    fn interfaces(&self) -> anyhow::Result<Vec<NetIface>> {
        let networks = sysinfo::Networks::new_with_refreshed_list()?;
        let mut out = Vec::new();
        for (name, data) in networks.iter() {
            let name = name.to_string_lossy();
            // Bỏ loopback và cặp veth của container: không giúp nhận diện máy.
            if name == "lo" || name.starts_with("veth") {
                continue;
            }
            let mac = data.mac_address();
            let mac = (!mac.is_unspecified()).then(|| mac.to_string());
            let mut ips: Vec<_> = data
                .ip_networks()
                .iter()
                .map(|n| n.addr)
                .filter(reportable_ip)
                .collect();
            ips.sort();
            ips.dedup();
            if mac.is_some() || !ips.is_empty() {
                out.push(NetIface {
                    name: name.into_owned(),
                    mac,
                    ips,
                });
            }
        }
        Ok(out)
    }
}

/// Gói snap đang cài.
pub trait SnapSource: Send + Sync {
    fn snaps(&self) -> impl Future<Output = anyhow::Result<Vec<Package>>> + Send;
}

/// Hỏi snapd qua REST trên Unix socket. Máy không có snapd thì trả danh sách rỗng.
#[derive(Debug, Clone)]
pub struct SnapdClient {
    pub socket: PathBuf,
}

impl Default for SnapdClient {
    fn default() -> Self {
        Self {
            socket: PathBuf::from("/run/snapd.socket"),
        }
    }
}

const SNAPD_TIMEOUT: Duration = Duration::from_secs(30);

impl SnapSource for SnapdClient {
    async fn snaps(&self) -> anyhow::Result<Vec<Package>> {
        let body = tokio::time::timeout(SNAPD_TIMEOUT, snapd_get(&self.socket, "/v2/snaps"))
            .await
            .context("snapd did not answer in time")??;
        match body {
            None => Ok(Vec::new()),
            Some(body) => super::parse::snapd_snaps(&body),
        }
    }
}

/// `None` khi socket không tồn tại (máy không cài snapd).
#[cfg(unix)]
async fn snapd_get(socket: &std::path::Path, path: &str) -> anyhow::Result<Option<Vec<u8>>> {
    use http_body_util::{BodyExt, Empty, Limited};
    use hyper::body::Bytes;
    use hyper::header::HOST;
    use hyper_util::rt::TokioIo;

    const SNAPD_RESPONSE_LIMIT: usize = 16 * 1024 * 1024;

    let stream = match tokio::net::UnixStream::connect(socket).await {
        Ok(s) => s,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("connect {}", socket.display())),
    };
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    let conn_task = tokio::spawn(conn);
    let req = hyper::Request::get(path)
        .header(HOST, "localhost")
        .body(Empty::<Bytes>::new())?;
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let body = Limited::new(resp.into_body(), SNAPD_RESPONSE_LIMIT)
        .collect()
        .await
        .map_err(|e| anyhow::anyhow!("read snapd response: {e}"))?
        .to_bytes();
    conn_task.abort();
    if !status.is_success() {
        bail!("snapd returned HTTP {status}");
    }
    Ok(Some(body.to_vec()))
}

#[cfg(not(unix))]
async fn snapd_get(_socket: &std::path::Path, _path: &str) -> anyhow::Result<Option<Vec<u8>>> {
    Ok(None)
}

/// Danh sách bản cập nhật đang chờ, dạng văn bản của `apt list --upgradable`.
pub trait UpdateSource: Send + Sync {
    fn upgradable(&self) -> impl Future<Output = anyhow::Result<String>> + Send;
}

/// Chạy `apt list --upgradable`. Chỉ đọc danh sách gói có sẵn; không chạy
/// `apt-get update` (Ubuntu đã có timer `apt-daily` làm mới mỗi ngày) nên
/// không tranh khóa apt với `unattended-upgrades`.
#[derive(Debug, Default)]
pub struct AptList;

const APT_TIMEOUT: Duration = Duration::from_secs(120);

impl UpdateSource for AptList {
    async fn upgradable(&self) -> anyhow::Result<String> {
        let child = tokio::process::Command::new("apt")
            .args(["list", "--upgradable"])
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn();
        let child = match child {
            Ok(c) => c,
            // Không phải máy Debian/Ubuntu.
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
            Err(err) => return Err(err).context("run apt list"),
        };
        let out = tokio::time::timeout(APT_TIMEOUT, child.wait_with_output())
            .await
            .context("apt list timed out")??;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!("apt list failed ({}): {}", out.status, stderr.trim());
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}
