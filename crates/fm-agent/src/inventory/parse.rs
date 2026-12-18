//! Parse các file và đầu ra văn bản nhỏ: `/etc/os-release`, `/proc/cpuinfo`,
//! `/proc/meminfo`, `apt list --upgradable`, và JSON của snapd.

use std::collections::HashMap;

use anyhow::{Context, bail};
use fm_proto::{Package, PackageSource, PendingUpdate};
use serde::Deserialize;

/// `/etc/os-release`: các dòng `KEY=value`, value có thể nằm trong nháy đơn
/// hoặc nháy kép (trong nháy kép, `\` thoát ký tự kế tiếp).
pub fn os_release(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw)) = line.split_once('=') else {
            continue;
        };
        out.insert(key.trim().to_owned(), unquote(raw.trim()));
    }
    out
}

fn unquote(raw: &str) -> String {
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return inner.to_owned();
    }
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    raw.to_owned()
}

/// Tên CPU và số luồng (logical CPU) từ `/proc/cpuinfo`.
pub fn cpuinfo(text: &str) -> (String, u32) {
    let mut model = None;
    let mut count: u32 = 0;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        match key.trim() {
            "processor" => count = count.saturating_add(1),
            // x86 có "model name"; một số máy ARM chỉ có "Model" hoặc "Hardware".
            "model name" | "Model" | "Hardware" if model.is_none() => {
                let v = value.trim();
                if !v.is_empty() {
                    model = Some(v.to_owned());
                }
            }
            _ => {}
        }
    }
    (model.unwrap_or_else(|| "unknown".to_owned()), count)
}

/// `MemTotal` trong `/proc/meminfo`, đổi ra byte.
pub fn mem_total(text: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let rest = line.strip_prefix("MemTotal:")?;
        let kib: u64 = rest.trim().strip_suffix("kB")?.trim().parse().ok()?;
        kib.checked_mul(1024)
    })
}

/// Đầu ra của `apt list --upgradable` (chạy với `LC_ALL=C`), mỗi dòng dạng
/// `firefox/noble-updates,noble-security 125.0 amd64 [upgradable from: 124.0]`.
/// Bản cập nhật là bản vá bảo mật khi một trong các nguồn có đuôi `-security`.
pub fn apt_upgradable(text: &str) -> Vec<PendingUpdate> {
    let mut out: Vec<PendingUpdate> = text
        .lines()
        .filter(|line| line.contains("[upgradable from:"))
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (name, suites) = fields.next()?.split_once('/')?;
            let version = fields.next()?;
            Some(PendingUpdate {
                name: name.to_owned(),
                version: version.to_owned(),
                security: suites.split(',').any(|s| s.ends_with("-security")),
            })
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out.dedup_by(|a, b| a.name == b.name);
    out
}

#[derive(Deserialize)]
struct SnapdResponse {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    result: serde_json::Value,
}

#[derive(Deserialize)]
struct SnapInfo {
    name: String,
    version: String,
}

/// Phản hồi của `GET /v2/snaps` trên `/run/snapd.socket`.
pub fn snapd_snaps(body: &[u8]) -> anyhow::Result<Vec<Package>> {
    let resp: SnapdResponse = serde_json::from_slice(body).context("invalid snapd response")?;
    if resp.kind != "sync" {
        bail!("snapd returned {}: {}", resp.kind, resp.result);
    }
    let snaps: Vec<SnapInfo> =
        serde_json::from_value(resp.result).context("unexpected snapd result")?;
    let mut out: Vec<Package> = snaps
        .into_iter()
        .map(|s| Package {
            name: s.name,
            version: s.version,
            source: PackageSource::Snap,
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Giá trị cuối cùng của `key` (không phân biệt hoa thường) trong một file
/// cấu hình apt dạng `Key "value";`. Bỏ chú thích `//` và `#`. Không hiểu
/// cú pháp lồng `APT { Periodic { … } }` (Ubuntu không dùng cho khóa này).
pub fn apt_conf_value(text: &str, key: &str) -> Option<String> {
    let mut found = None;
    for line in text.lines() {
        let line = line.split("//").next().unwrap_or_default().trim();
        if line.starts_with('#') {
            continue;
        }
        let Some((k, rest)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        if !k.eq_ignore_ascii_case(key) {
            continue;
        }
        let rest = rest.trim().trim_end_matches(';').trim();
        if let Some(v) = rest.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
            found = Some(v.to_owned());
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_release_handles_quotes_and_comments() {
        let m = os_release(
            "# comment\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nX='single quoted'\nY=\"a \\\"b\\\"\"\nbroken line\n",
        );
        assert_eq!(m["NAME"], "Ubuntu");
        assert_eq!(m["VERSION_ID"], "24.04");
        assert_eq!(m["ID"], "ubuntu");
        assert_eq!(m["X"], "single quoted");
        assert_eq!(m["Y"], "a \"b\"");
        assert!(!m.contains_key("broken line"));
    }

    #[test]
    fn cpuinfo_counts_logical_cpus() {
        let text = "processor\t: 0\nmodel name\t: Intel(R) Core(TM) i5-10500\n\nprocessor\t: 1\nmodel name\t: Intel(R) Core(TM) i5-10500\n";
        assert_eq!(cpuinfo(text), ("Intel(R) Core(TM) i5-10500".into(), 2));
        assert_eq!(cpuinfo(""), ("unknown".into(), 0));
    }

    #[test]
    fn mem_total_in_bytes() {
        assert_eq!(
            mem_total("MemTotal:       16314560 kB\nMemFree: 1 kB\n"),
            Some(16_314_560 * 1024)
        );
        assert_eq!(mem_total("MemFree: 1 kB\n"), None);
    }

    #[test]
    fn apt_list_marks_security_updates() {
        let text = "\
Listing... Done
firefox/noble-updates,noble-security 125.0+build3-0ubuntu0.24.04.1 amd64 [upgradable from: 124.0+build1-0ubuntu0.24.04.1]
libgl1-mesa-dri/noble-updates 24.0.9-0ubuntu0.1 amd64 [upgradable from: 24.0.5-0ubuntu0.1]
N: There is 1 additional version. Please use the '-a' switch to see it
";
        let ups = apt_upgradable(text);
        assert_eq!(ups.len(), 2);
        assert_eq!(ups[0].name, "firefox");
        assert_eq!(ups[0].version, "125.0+build3-0ubuntu0.24.04.1");
        assert!(ups[0].security);
        assert_eq!(ups[1].name, "libgl1-mesa-dri");
        assert!(!ups[1].security);
        assert!(apt_upgradable("Listing... Done\n").is_empty());
    }

    #[test]
    fn snapd_error_is_reported() {
        let body = br#"{"type":"error","status-code":401,"result":{"message":"access denied"}}"#;
        assert!(snapd_snaps(body).is_err());
        assert!(snapd_snaps(b"not json").is_err());
    }

    #[test]
    fn reads_apt_periodic_setting() {
        let text = "\
APT::Periodic::Update-Package-Lists \"1\";
// APT::Periodic::Unattended-Upgrade \"0\";
apt::periodic::unattended-upgrade   \"1\" ;
# APT::Periodic::Unattended-Upgrade \"0\";
";
        assert_eq!(
            apt_conf_value(text, "APT::Periodic::Unattended-Upgrade").as_deref(),
            Some("1")
        );
        assert_eq!(
            apt_conf_value(
                "APT::Periodic::Unattended-Upgrade \"0\";\n",
                "APT::Periodic::Unattended-Upgrade"
            )
            .as_deref(),
            Some("0")
        );
        assert_eq!(
            apt_conf_value("", "APT::Periodic::Unattended-Upgrade"),
            None
        );
    }
}
