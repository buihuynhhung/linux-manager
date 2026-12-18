//! Số liệu gửi trong heartbeat: CPU, RAM, đĩa, uptime, IP, người đang đăng nhập
//! và họ có đang thao tác không.

use std::collections::BTreeSet;
use std::net::IpAddr;

use fm_proto::{CpuPct, DiskUsage, Heartbeat, UserActivity};
use sysinfo::{Disks, Networks, System};
use tokio::sync::watch;

/// Nguồn số liệu; bản giả dùng trong test.
pub trait Metrics: Send {
    fn heartbeat(&mut self) -> Heartbeat;
}

/// Hệ thống file ảo hoặc chỉ đọc không cần báo dung lượng.
const SKIPPED_FS: &[&str] = &[
    "squashfs",
    "tmpfs",
    "devtmpfs",
    "overlay",
    "ramfs",
    "efivarfs",
    "autofs",
    "proc",
    "sysfs",
    "nsfs",
    "fuse.snapfuse",
];

pub struct SystemMetrics {
    sys: System,
    disks: Disks,
    networks: Networks,
    /// Bản đọc logind mới nhất (xem [`crate::activity`]).
    activity: Option<watch::Receiver<Option<UserActivity>>>,
}

impl SystemMetrics {
    pub fn new() -> anyhow::Result<Self> {
        let mut sys = System::new()?;
        // Lần đọc CPU đầu tiên làm mốc; tải CPU tính theo chênh lệch giữa hai lần.
        sys.refresh_cpu_usage();
        crate::procs::refresh(&mut sys);
        Ok(Self {
            sys,
            disks: Disks::new_with_refreshed_list()?,
            networks: Networks::new_with_refreshed_list()?,
            activity: None,
        })
    }

    /// Gửi kèm mức hoạt động của người dùng trong heartbeat.
    pub fn with_activity(mut self, activity: watch::Receiver<Option<UserActivity>>) -> Self {
        self.activity = Some(activity);
        self
    }
}

impl Metrics for SystemMetrics {
    fn heartbeat(&mut self) -> Heartbeat {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        crate::procs::refresh(&mut self.sys);
        self.disks.refresh(true);
        self.networks.refresh(true);

        let disks = one_mount_per_device(
            self.disks
                .iter()
                .filter(|d| {
                    let fs = d.file_system().to_string_lossy();
                    d.total_space() > 0 && !SKIPPED_FS.contains(&fs.as_ref())
                })
                .map(|d| {
                    (
                        d.name().to_string_lossy().into_owned(),
                        DiskUsage {
                            mount: d.mount_point().to_string_lossy().into_owned(),
                            total: d.total_space(),
                            used: d.total_space().saturating_sub(d.available_space()),
                        },
                    )
                }),
        );

        let ips: BTreeSet<IpAddr> = self
            .networks
            .values()
            .flat_map(|data| data.ip_networks())
            .map(|net| net.addr)
            .filter(reportable_ip)
            .collect();

        Heartbeat {
            cpu_pct: CpuPct::clamped(self.sys.global_cpu_usage()),
            mem_used: self.sys.used_memory(),
            mem_total: self.sys.total_memory(),
            disks,
            uptime_s: System::uptime().unwrap_or(0),
            ips: ips.into_iter().collect(),
            logged_users: crate::users::logged_users(),
            user_activity: self.activity.as_ref().and_then(|a| *a.borrow()),
            top_procs: Some(crate::procs::top_procs(&self.sys)),
        }
    }
}

/// Mỗi thiết bị (`/dev/…`) chỉ báo một lần, ở điểm mount ngắn nhất: bind
/// mount của cùng một filesystem (snap như `/var/snap/firefox/common/host-hunspell`,
/// `StateDirectory`/`PrivateTmp` của systemd như `/var/lib/fm-agent`, `/var/tmp`)
/// lặp lại đúng số liệu của `/` nên bỏ đi. Giữ thứ tự theo điểm mount.
pub(crate) fn one_mount_per_device(
    disks: impl IntoIterator<Item = (String, DiskUsage)>,
) -> Vec<DiskUsage> {
    let mut best: std::collections::BTreeMap<String, DiskUsage> = Default::default();
    for (device, disk) in disks {
        let shorter = |old: &DiskUsage| {
            let depth = |m: &str| m.split('/').filter(|p| !p.is_empty()).count();
            (depth(&disk.mount), disk.mount.len()) < (depth(&old.mount), old.mount.len())
        };
        match best.get(&device) {
            Some(old) if !shorter(old) => {}
            _ => {
                best.insert(device, disk);
            }
        }
    }
    let mut out: Vec<DiskUsage> = best.into_values().collect();
    out.sort_by(|a, b| a.mount.cmp(&b.mount));
    out.dedup_by(|a, b| a.mount == b.mount);
    out
}

/// Bỏ loopback và IPv6 link-local (fe80::/10).
pub(crate) fn reportable_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified(),
        IpAddr::V6(v6) => {
            !v6.is_loopback() && !v6.is_unspecified() && (v6.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk(mount: &str, used: u64) -> DiskUsage {
        DiskUsage {
            mount: mount.into(),
            total: 233,
            used,
        }
    }

    #[test]
    fn bind_mounts_of_the_same_device_are_reported_once() {
        let out = one_mount_per_device([
            (
                "/dev/nvme0n1p2".into(),
                disk("/var/snap/firefox/common/host-hunspell", 229),
            ),
            ("/dev/nvme0n1p2".into(), disk("/var/lib/fm-agent", 229)),
            ("/dev/nvme0n1p2".into(), disk("/", 229)),
            ("/dev/nvme0n1p1".into(), disk("/boot/efi", 6)),
            ("/dev/nvme0n1p2".into(), disk("/var/tmp", 229)),
            ("/dev/sdb1".into(), disk("/data", 10)),
        ]);
        let mounts: Vec<&str> = out.iter().map(|d| d.mount.as_str()).collect();
        assert_eq!(mounts, ["/", "/boot/efi", "/data"]);
    }

    #[test]
    fn filters_loopback_and_link_local() {
        let keep = |s: &str| reportable_ip(&s.parse().unwrap());
        assert!(keep("10.8.0.12"));
        assert!(keep("192.168.1.20"));
        assert!(keep("2001:db8::1"));
        assert!(!keep("127.0.0.1"));
        assert!(!keep("::1"));
        assert!(!keep("fe80::1"));
        assert!(!keep("0.0.0.0"));
    }

    #[test]
    fn real_system_produces_a_valid_heartbeat() {
        let mut m = SystemMetrics::new().unwrap();
        let hb = m.heartbeat();
        assert!(hb.mem_total > 0);
        assert!(hb.mem_used <= hb.mem_total);
        assert!((0.0..=100.0).contains(&hb.cpu_pct.get()));
        // Phải qua được kiểm tra phía server.
        let json = serde_json::to_string(&fm_proto::AgentFrame::new(
            fm_proto::AgentMessage::Heartbeat(hb),
        ))
        .unwrap();
        serde_json::from_str::<fm_proto::AgentFrame>(&json).unwrap();
    }
}
