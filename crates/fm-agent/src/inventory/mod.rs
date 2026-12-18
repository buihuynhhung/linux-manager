//! Thu thập inventory: phần cứng, hệ điều hành, mạng, gói deb và snap, bản cập
//! nhật đang chờ, có cần khởi động lại không.
//!
//! Chạy khi khởi động, mỗi 6 giờ và khi server gửi `refresh`. Mỗi lần thu được
//! tính hash; phiên WebSocket chỉ gửi khi hash khác hash server đang có.

pub mod dpkg;
pub mod parse;
pub mod sources;

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use fm_proto::{Hardware, Inventory, InventoryHash, NetIface, OsInfo, Package, PendingUpdate};
use serde::Serialize;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use self::sources::{
    AptList, Files, NetworkSource, RootFs, SnapSource, SnapdClient, SysinfoNetwork, UpdateSource,
};

/// Chu kỳ thu thập định kỳ.
pub const INVENTORY_PERIOD: Duration = Duration::from_secs(6 * 60 * 60);
/// Thu thập lỗi thì thử lại sớm hơn chu kỳ thường.
pub const RETRY_AFTER_ERROR: Duration = Duration::from_secs(10 * 60);

/// Một lần thu thập inventory; bản giả dùng trong test.
pub trait Collect: Send + Sync + 'static {
    fn collect(&self) -> impl Future<Output = anyhow::Result<Inventory>> + Send;
}

/// Gom các nguồn dữ liệu.
pub struct Collector<F, N, S, U> {
    pub files: Arc<F>,
    pub network: N,
    pub snap: S,
    pub updates: U,
}

impl Collector<RootFs, SysinfoNetwork, SnapdClient, AptList> {
    /// Các nguồn thật của máy đang chạy.
    pub fn system() -> Self {
        Self {
            files: Arc::new(RootFs::system()),
            network: SysinfoNetwork,
            snap: SnapdClient::default(),
            updates: AptList,
        }
    }
}

impl<F, N, S, U> Collect for Collector<F, N, S, U>
where
    F: Files,
    N: NetworkSource + 'static,
    S: SnapSource + 'static,
    U: UpdateSource + 'static,
{
    async fn collect(&self) -> anyhow::Result<Inventory> {
        // dpkg/status vài MB: đọc ngoài luồng async.
        let files = self.files.clone();
        let from_files = tokio::task::spawn_blocking(move || read_files(files.as_ref()))
            .await
            .context("file reader panicked")??;
        let network = self.network.interfaces().context("network interfaces")?;
        let snaps = self.snap.snaps().await.context("snap packages")?;
        let updates =
            parse::apt_upgradable(&self.updates.upgradable().await.context("pending updates")?);

        let mut packages = from_files.debs;
        packages.extend(snaps);
        Ok(with_auto_upgrades(
            build(
                from_files.hardware,
                from_files.os,
                network,
                packages,
                updates,
                from_files.reboot_required,
            ),
            Some(from_files.auto_upgrades),
        ))
    }
}

struct FromFiles {
    hardware: Hardware,
    os: OsInfo,
    debs: Vec<Package>,
    reboot_required: bool,
    auto_upgrades: bool,
}

/// Giá trị giữ chỗ mà nhà sản xuất để lại trong DMI, coi như không có.
const DMI_PLACEHOLDERS: &[&str] = &[
    "to be filled by o.e.m.",
    "default string",
    "not specified",
    "system product name",
    "system manufacturer",
    "none",
    "0",
];

fn dmi(files: &dyn Files, name: &str) -> Option<String> {
    // `product_serial` chỉ root đọc được; thiếu quyền thì bỏ qua trường đó.
    let text = files.read(&format!("/sys/class/dmi/id/{name}")).ok()??;
    let value = text.trim();
    let placeholder = DMI_PLACEHOLDERS.contains(&value.to_ascii_lowercase().as_str());
    (!value.is_empty() && !placeholder).then(|| value.to_owned())
}

fn read_files(files: &dyn Files) -> anyhow::Result<FromFiles> {
    let (cpu_model, cpu_cores) = parse::cpuinfo(&files.read("/proc/cpuinfo")?.unwrap_or_default());
    let mem_total = files
        .read("/proc/meminfo")?
        .as_deref()
        .and_then(parse::mem_total)
        .unwrap_or(0);
    let hardware = Hardware {
        vendor: dmi(files, "sys_vendor"),
        model: dmi(files, "product_name"),
        serial: dmi(files, "product_serial"),
        bios_version: dmi(files, "bios_version"),
        bios_date: dmi(files, "bios_date"),
        cpu_model,
        cpu_cores,
        mem_total,
    };

    let os_release = match files.read("/etc/os-release")? {
        Some(text) => text,
        None => match files.read("/usr/lib/os-release")? {
            Some(text) => text,
            None => bail!("no /etc/os-release"),
        },
    };
    let mut fields = parse::os_release(&os_release);
    let kernel = files
        .read("/proc/sys/kernel/osrelease")?
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    let os = OsInfo {
        id: fields.remove("ID").unwrap_or_default(),
        version_id: fields.remove("VERSION_ID").unwrap_or_default(),
        pretty_name: fields.remove("PRETTY_NAME").unwrap_or_default(),
        kernel,
    };

    let debs = files
        .read("/var/lib/dpkg/status")?
        .map(|text| dpkg::parse_status(&text))
        .unwrap_or_default();
    let reboot_required = files.read("/var/run/reboot-required")?.is_some();
    let auto_upgrades = auto_upgrades_enabled(files, &debs)?;

    Ok(FromFiles {
        hardware,
        os,
        debs,
        reboot_required,
        auto_upgrades,
    })
}

/// File cấu hình apt chứa `APT::Periodic::Unattended-Upgrade` trên Ubuntu,
/// theo thứ tự apt đọc (file sau ghi đè file trước).
const APT_PERIODIC_FILES: [&str; 2] = [
    "/etc/apt/apt.conf.d/10periodic",
    "/etc/apt/apt.conf.d/20auto-upgrades",
];

/// `unattended-upgrades` đã cài và được bật chạy hằng ngày (timer
/// `apt-daily-upgrade` của Ubuntu sẽ tự cài bản vá).
fn auto_upgrades_enabled(files: &dyn Files, debs: &[Package]) -> anyhow::Result<bool> {
    if !debs.iter().any(|p| p.name == "unattended-upgrades") {
        return Ok(false);
    }
    let mut value = None;
    for path in APT_PERIODIC_FILES {
        if let Some(text) = files.read(path)?
            && let Some(v) = parse::apt_conf_value(&text, "APT::Periodic::Unattended-Upgrade")
        {
            value = Some(v);
        }
    }
    Ok(value.is_some_and(|v| !v.is_empty() && v != "0"))
}

/// Gắn cờ `unattended-upgrades` vào inventory và tính lại hash.
pub fn with_auto_upgrades(mut inv: Inventory, auto_upgrades: Option<bool>) -> Inventory {
    inv.auto_upgrades = auto_upgrades;
    inv.hash = content_hash(&Content {
        hardware: &inv.hardware,
        os: &inv.os,
        network: &inv.network,
        packages: &inv.packages,
        updates: &inv.updates,
        reboot_required: inv.reboot_required,
        auto_upgrades: inv.auto_upgrades,
    });
    inv
}

/// Sắp xếp mọi danh sách (để hash không phụ thuộc thứ tự đọc) rồi tính hash.
pub fn build(
    hardware: Hardware,
    os: OsInfo,
    mut network: Vec<NetIface>,
    mut packages: Vec<Package>,
    mut updates: Vec<PendingUpdate>,
    reboot_required: bool,
) -> Inventory {
    for iface in &mut network {
        iface.ips.sort();
    }
    network.sort_by(|a, b| a.name.cmp(&b.name));
    packages.sort_by(|a, b| {
        (a.name.as_str(), a.source as u8, a.version.as_str()).cmp(&(
            b.name.as_str(),
            b.source as u8,
            b.version.as_str(),
        ))
    });
    updates.sort_by(|a, b| a.name.cmp(&b.name));

    let hash = content_hash(&Content {
        hardware: &hardware,
        os: &os,
        network: &network,
        packages: &packages,
        updates: &updates,
        reboot_required,
        auto_upgrades: None,
    });
    Inventory {
        hash,
        hardware,
        os,
        network,
        packages,
        updates,
        reboot_required,
        auto_upgrades: None,
    }
}

/// Mọi trường của inventory trừ chính hash.
#[derive(Serialize)]
struct Content<'a> {
    hardware: &'a Hardware,
    os: &'a OsInfo,
    network: &'a [NetIface],
    packages: &'a [Package],
    updates: &'a [PendingUpdate],
    reboot_required: bool,
    /// Bỏ khi `None` để hash của inventory cũ không đổi.
    #[serde(skip_serializing_if = "Option::is_none")]
    auto_upgrades: Option<bool>,
}

fn content_hash(content: &Content<'_>) -> InventoryHash {
    // Serialize struct không bao giờ lỗi (không có map khóa lạ); nếu có thì
    // hash của chuỗi rỗng vẫn là một giá trị hợp lệ.
    let json = serde_json::to_vec(content).unwrap_or_default();
    let digest = ring::digest::digest(&ring::digest::SHA256, &json);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    InventoryHash::from_bytes(out)
}

/// Lối vào inventory cho phiên WebSocket: bản mới nhất và yêu cầu thu lại.
#[derive(Debug, Clone)]
pub struct InventoryHandle {
    latest: watch::Receiver<Option<Arc<Inventory>>>,
    refresh: Arc<Notify>,
}

impl InventoryHandle {
    /// Theo dõi bản mới nhất; báo thay đổi chỉ khi hash đổi.
    pub fn subscribe(&self) -> watch::Receiver<Option<Arc<Inventory>>> {
        self.latest.clone()
    }

    pub fn latest(&self) -> Option<Arc<Inventory>> {
        self.latest.borrow().clone()
    }

    /// Thu lại ngay (lệnh `refresh`). Nhiều yêu cầu dồn lại thành một lần.
    pub fn request_refresh(&self) {
        self.refresh.notify_one();
    }
}

/// Chạy vòng thu thập nền: ngay lập tức, rồi mỗi [`INVENTORY_PERIOD`] hoặc khi
/// có yêu cầu refresh.
pub fn spawn_collector<C: Collect>(collector: C) -> (InventoryHandle, JoinHandle<()>) {
    let (tx, rx) = watch::channel(None);
    let refresh = Arc::new(Notify::new());
    let handle = InventoryHandle {
        latest: rx,
        refresh: refresh.clone(),
    };
    let task = tokio::spawn(async move {
        loop {
            let wait = match collector.collect().await {
                Ok(inv) => {
                    let hash = inv.hash;
                    let changed = tx.send_if_modified(|cur| {
                        if cur.as_ref().map(|c| c.hash) == Some(hash) {
                            false
                        } else {
                            *cur = Some(Arc::new(inv));
                            true
                        }
                    });
                    tracing::info!(%hash, changed, "inventory collected");
                    INVENTORY_PERIOD
                }
                Err(err) => {
                    tracing::warn!(error = %format!("{err:#}"), "inventory collection failed");
                    RETRY_AFTER_ERROR
                }
            };
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = refresh.notified() => tracing::info!("inventory refresh requested"),
            }
        }
    });
    (handle, task)
}
