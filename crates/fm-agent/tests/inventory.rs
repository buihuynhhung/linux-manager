#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Thu thập inventory từ file mẫu trong `tests/fixtures`, và lịch thu thập
//! (khởi động, mỗi 6 giờ, refresh) với thời gian giả.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fm_agent::inventory::sources::{Files, NetworkSource, RootFs, SnapSource, UpdateSource};
use fm_agent::inventory::{
    Collect, Collector, INVENTORY_PERIOD, RETRY_AFTER_ERROR, build, parse, spawn_collector,
    with_auto_upgrades,
};
use fm_proto::{Hardware, Inventory, NetIface, OsInfo, Package, PackageSource};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

struct FakeNetwork(Vec<NetIface>);

impl NetworkSource for FakeNetwork {
    fn interfaces(&self) -> anyhow::Result<Vec<NetIface>> {
        Ok(self.0.clone())
    }
}

/// Đọc JSON mẫu của snapd và parse như bản thật.
struct FixtureSnaps;

impl SnapSource for FixtureSnaps {
    async fn snaps(&self) -> anyhow::Result<Vec<Package>> {
        parse::snapd_snaps(&std::fs::read(fixture("snapd-snaps.json"))?)
    }
}

struct NoSnaps;

impl SnapSource for NoSnaps {
    async fn snaps(&self) -> anyhow::Result<Vec<Package>> {
        Ok(Vec::new())
    }
}

struct FixtureUpdates;

impl UpdateSource for FixtureUpdates {
    async fn upgradable(&self) -> anyhow::Result<String> {
        Ok(std::fs::read_to_string(fixture("apt-upgradable.txt"))?)
    }
}

struct NoUpdates;

impl UpdateSource for NoUpdates {
    async fn upgradable(&self) -> anyhow::Result<String> {
        Ok("Listing... Done\n".into())
    }
}

/// Hệ thống file trong RAM, cho trường hợp máy ảo thiếu DMI.
struct MemFs(HashMap<&'static str, &'static str>);

impl Files for MemFs {
    fn read(&self, path: &str) -> io::Result<Option<String>> {
        Ok(self.0.get(path).map(|s| (*s).to_owned()))
    }
}

fn lan() -> Vec<NetIface> {
    vec![
        NetIface {
            name: "wlp2s0".into(),
            mac: Some("aa:bb:cc:00:11:23".into()),
            ips: vec![],
        },
        NetIface {
            name: "enp1s0".into(),
            mac: Some("aa:bb:cc:00:11:22".into()),
            ips: vec![
                "192.168.1.20".parse().unwrap(),
                "10.8.0.12".parse().unwrap(),
            ],
        },
    ]
}

async fn collect_fixture() -> Inventory {
    Collector {
        files: Arc::new(RootFs::new(fixture("rootfs"))),
        network: FakeNetwork(lan()),
        snap: FixtureSnaps,
        updates: FixtureUpdates,
    }
    .collect()
    .await
    .unwrap()
}

#[tokio::test]
async fn collects_everything_from_fixture_files() {
    let inv = collect_fixture().await;

    assert_eq!(
        inv.hardware,
        Hardware {
            vendor: Some("Dell Inc.".into()),
            model: Some("OptiPlex 7090".into()),
            serial: Some("ABC1234".into()),
            bios_version: Some("1.20.0".into()),
            bios_date: Some("05/01/2024".into()),
            cpu_model: "Intel(R) Core(TM) i5-10500 CPU @ 3.10GHz".into(),
            cpu_cores: 4,
            mem_total: 16_314_560 * 1024,
        }
    );
    assert_eq!(
        inv.os,
        OsInfo {
            id: "ubuntu".into(),
            version_id: "24.04".into(),
            pretty_name: "Ubuntu 24.04.1 LTS".into(),
            kernel: "6.8.0-49-generic".into(),
        }
    );
    assert!(inv.reboot_required);

    // Mạng được sắp theo tên, IP trong mỗi card cũng được sắp.
    assert_eq!(inv.network[0].name, "enp1s0");
    assert_eq!(inv.network[0].ips[0].to_string(), "10.8.0.12");

    let debs: Vec<(&str, &str)> = inv
        .packages
        .iter()
        .filter(|p| p.source == PackageSource::Deb)
        .map(|p| (p.name.as_str(), p.version.as_str()))
        .collect();
    assert_eq!(
        debs,
        [
            ("adduser", "3.137ubuntu1"),
            ("bash", "5.2.21-2ubuntu4"),
            ("firefox", "1:1snap1-0ubuntu5"),
            ("libc6:amd64", "2.39-0ubuntu8.3"),
            ("libc6:i386", "2.39-0ubuntu8.3"),
            ("libreoffice-calc", "4:24.2.7-0ubuntu0.24.04.1"),
            ("openssh-server", "1:9.6p1-3ubuntu13.5"),
        ],
        "config-files and half-installed packages are excluded"
    );
    let snaps: Vec<&str> = inv
        .packages
        .iter()
        .filter(|p| p.source == PackageSource::Snap)
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(snaps, ["core22", "firefox", "snap-store"]);
    // Gói deb và snap cùng tên đứng cạnh nhau, deb trước.
    let firefox: Vec<PackageSource> = inv
        .packages
        .iter()
        .filter(|p| p.name == "firefox")
        .map(|p| p.source)
        .collect();
    assert_eq!(firefox, [PackageSource::Deb, PackageSource::Snap]);

    let updates: Vec<(&str, bool)> = inv
        .updates
        .iter()
        .map(|u| (u.name.as_str(), u.security))
        .collect();
    assert_eq!(
        updates,
        [
            ("libc6", true),
            ("libreoffice-calc", false),
            ("openssh-server", true)
        ]
    );
}

#[tokio::test]
async fn virtual_machine_without_dmi_or_snapd() {
    let fs = MemFs(HashMap::from([
        ("/etc/os-release", "ID=ubuntu\nVERSION_ID=\"22.04\"\n"),
        (
            "/proc/cpuinfo",
            "processor : 0\nmodel name : QEMU Virtual CPU\n",
        ),
        // DMI chỉ có giá trị giữ chỗ.
        ("/sys/class/dmi/id/sys_vendor", "To Be Filled By O.E.M.\n"),
        ("/sys/class/dmi/id/product_serial", "\n"),
    ]));
    let inv = Collector {
        files: Arc::new(fs),
        network: FakeNetwork(vec![]),
        snap: NoSnaps,
        updates: NoUpdates,
    }
    .collect()
    .await
    .unwrap();
    assert_eq!(inv.hardware.vendor, None);
    assert_eq!(inv.hardware.serial, None);
    assert_eq!(inv.hardware.model, None);
    assert_eq!(inv.hardware.cpu_model, "QEMU Virtual CPU");
    assert_eq!(inv.hardware.mem_total, 0);
    assert_eq!(inv.os.version_id, "22.04");
    assert_eq!(inv.os.pretty_name, "");
    assert!(inv.packages.is_empty());
    assert!(inv.updates.is_empty());
    assert!(!inv.reboot_required);
}

#[tokio::test]
async fn missing_os_release_is_an_error() {
    let result = Collector {
        files: Arc::new(MemFs(HashMap::new())),
        network: FakeNetwork(vec![]),
        snap: NoSnaps,
        updates: NoUpdates,
    }
    .collect()
    .await;
    assert!(result.is_err());
}

#[tokio::test]
async fn hash_is_stable_and_order_independent() {
    let a = collect_fixture().await;
    let b = collect_fixture().await;
    assert_eq!(a.hash, b.hash, "same machine, same hash");

    // Đảo thứ tự đầu vào: hash không đổi.
    let mut packages = a.packages.clone();
    packages.reverse();
    let mut network = a.network.clone();
    network.reverse();
    let c = with_auto_upgrades(
        build(
            a.hardware.clone(),
            a.os.clone(),
            network,
            packages,
            a.updates.clone(),
            a.reboot_required,
        ),
        a.auto_upgrades,
    );
    assert_eq!(c.hash, a.hash);

    // Một gói đổi phiên bản: hash đổi.
    let mut packages = a.packages.clone();
    packages[0].version.push_str("+1");
    let d = with_auto_upgrades(
        build(
            a.hardware.clone(),
            a.os.clone(),
            a.network.clone(),
            packages,
            a.updates.clone(),
            a.reboot_required,
        ),
        a.auto_upgrades,
    );
    assert_ne!(d.hash, a.hash);

    // Cờ cần khởi động lại đổi: hash đổi.
    let e = with_auto_upgrades(
        build(
            a.hardware.clone(),
            a.os.clone(),
            a.network.clone(),
            a.packages.clone(),
            a.updates.clone(),
            !a.reboot_required,
        ),
        a.auto_upgrades,
    );
    assert_ne!(e.hash, a.hash);

    // Bật unattended-upgrades: hash đổi.
    assert_eq!(a.auto_upgrades, Some(false));
    let f = with_auto_upgrades(a.clone(), Some(true));
    assert_ne!(f.hash, a.hash);
}

/// Bản giả đếm số lần thu thập; nội dung (và hash) theo `version`.
struct Counting {
    calls: Arc<AtomicUsize>,
    version: Arc<Mutex<u32>>,
    fail: Arc<Mutex<bool>>,
}

impl Collect for Counting {
    async fn collect(&self) -> anyhow::Result<Inventory> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if *self.fail.lock().unwrap() {
            anyhow::bail!("fake failure");
        }
        let version = *self.version.lock().unwrap();
        Ok(build(
            Hardware {
                vendor: None,
                model: None,
                serial: None,
                bios_version: None,
                bios_date: None,
                cpu_model: "cpu".into(),
                cpu_cores: 1,
                mem_total: 1,
            },
            OsInfo {
                id: "ubuntu".into(),
                version_id: "24.04".into(),
                pretty_name: String::new(),
                kernel: format!("6.8.0-{version}"),
            },
            vec![],
            vec![],
            vec![],
            false,
        ))
    }
}

/// Nhường CPU cho task nền chạy hết phần việc không cần đồng hồ.
async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn collects_at_startup_every_six_hours_and_on_refresh() {
    let calls = Arc::new(AtomicUsize::new(0));
    let version = Arc::new(Mutex::new(1));
    let fail = Arc::new(Mutex::new(false));
    let (handle, _task) = spawn_collector(Counting {
        calls: calls.clone(),
        version: version.clone(),
        fail: fail.clone(),
    });
    let mut rx = handle.subscribe();

    // Khởi động: thu ngay.
    rx.changed().await.unwrap();
    let first = handle.latest().unwrap().hash;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Chưa tới 6 giờ: không thu.
    tokio::time::sleep(INVENTORY_PERIOD - Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Tới 6 giờ: thu lại; nội dung không đổi nên không báo thay đổi.
    tokio::time::sleep(Duration::from_secs(2)).await;
    settle().await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(!rx.has_changed().unwrap(), "same hash is not a change");

    // refresh: thu ngay, không chờ hết chu kỳ; nội dung đổi nên báo thay đổi.
    *version.lock().unwrap() = 2;
    handle.request_refresh();
    rx.changed().await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_ne!(handle.latest().unwrap().hash, first);
}

#[tokio::test(start_paused = true)]
async fn failed_collection_is_retried_sooner_and_keeps_the_last_inventory() {
    let calls = Arc::new(AtomicUsize::new(0));
    let fail = Arc::new(Mutex::new(false));
    let (handle, _task) = spawn_collector(Counting {
        calls: calls.clone(),
        version: Arc::new(Mutex::new(1)),
        fail: fail.clone(),
    });
    let mut rx = handle.subscribe();
    rx.changed().await.unwrap();
    let good = handle.latest().unwrap().hash;

    *fail.lock().unwrap() = true;
    handle.request_refresh();
    settle().await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        handle.latest().unwrap().hash,
        good,
        "last good inventory kept"
    );

    tokio::time::sleep(RETRY_AFTER_ERROR + Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(calls.load(Ordering::SeqCst), 3, "retried after 10 minutes");
}
