//! Số liệu gửi trong heartbeat: CPU, RAM, đĩa, uptime, IP, người đang đăng nhập.

use std::collections::BTreeSet;
use std::net::IpAddr;

use fm_proto::{CpuPct, DiskUsage, Heartbeat};
use sysinfo::{Disks, Networks, System};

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
}

impl SystemMetrics {
    pub fn new() -> anyhow::Result<Self> {
        let mut sys = System::new()?;
        // Lần đọc CPU đầu tiên làm mốc; tải CPU tính theo chênh lệch giữa hai lần.
        sys.refresh_cpu_usage();
        Ok(Self {
            sys,
            disks: Disks::new_with_refreshed_list()?,
            networks: Networks::new_with_refreshed_list()?,
        })
    }
}

impl Metrics for SystemMetrics {
    fn heartbeat(&mut self) -> Heartbeat {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        self.disks.refresh(true);
        self.networks.refresh(true);

        let mut seen = BTreeSet::new();
        let disks = self
            .disks
            .iter()
            .filter(|d| {
                let fs = d.file_system().to_string_lossy();
                d.total_space() > 0 && !SKIPPED_FS.contains(&fs.as_ref())
            })
            .filter(|d| seen.insert(d.mount_point().to_path_buf()))
            .map(|d| DiskUsage {
                mount: d.mount_point().to_string_lossy().into_owned(),
                total: d.total_space(),
                used: d.total_space().saturating_sub(d.available_space()),
            })
            .collect();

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
        }
    }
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
