//! Tiến trình ngốn CPU nhất, gửi trong heartbeat (`top_procs`) để server phát
//! hiện tiến trình chiếm CPU bất thường kéo dài (chương trình lỗi, đào coin…).
//!
//! `sysinfo` đo %CPU của mỗi tiến trình giữa hai lần đọc (một chu kỳ
//! heartbeat). Chỉ với vài tiến trình đứng đầu, agent đọc thêm
//! `/proc/<pid>/exe` (giữ đuôi `" (deleted)"` khi file đã bị xóa) và
//! `/proc/<pid>/status` (UID), rồi đổi UID ra tên qua `/etc/passwd`.

use std::collections::HashMap;

use fm_proto::agent::TOP_PROCS_MAX;
use fm_proto::{CpuPct, TopProc, TopProcs};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// Tiến trình dưới mức này (%CPU toàn máy) không đáng gửi.
const MIN_PCT: f32 = 1.0;

/// Một tiến trình đọc được từ `sysinfo`, trước khi bổ sung exe và user.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Sample {
    pub pid: u32,
    pub name: String,
    /// %CPU toàn máy (0–100).
    pub pct: f32,
}

/// Đọc lại %CPU của mọi tiến trình. Gọi một lần mỗi heartbeat.
pub(crate) fn refresh(sys: &mut System) {
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_cpu()
            .with_exe(UpdateKind::Never),
    );
}

/// Tiến trình ngốn CPU nhất theo lần đọc gần nhất của `sys`.
pub(crate) fn top_procs(sys: &System) -> TopProcs {
    let cores = sys.cpus().len().max(1) as f32;
    let samples = sys
        .processes()
        .values()
        // sysinfo liệt kê cả luồng (task) của tiến trình; chỉ lấy tiến trình.
        .filter(|p| p.thread_kind().is_none())
        .map(|p| Sample {
            pid: p.pid().as_u32(),
            name: p.name().to_string_lossy().into_owned(),
            pct: p.cpu_usage() / cores,
        });
    let top = pick_top(samples);
    if top.is_empty() {
        return TopProcs::default();
    }
    let passwd = std::fs::read_to_string("/etc/passwd")
        .map(|s| parse_passwd(&s))
        .unwrap_or_default();
    let procs = top
        .into_iter()
        .filter_map(|s| {
            let exe = std::fs::read_link(format!("/proc/{}/exe", s.pid))
                .ok()
                .map(|p| p.to_string_lossy().into_owned());
            let user = std::fs::read_to_string(format!("/proc/{}/status", s.pid))
                .ok()
                .and_then(|st| status_uid(&st))
                .map(|uid| passwd.get(&uid).cloned().unwrap_or_else(|| uid.to_string()));
            to_proto(s, exe, user)
        })
        .collect();
    TopProcs::new(procs).unwrap_or_default()
}

/// Tối đa [`TOP_PROCS_MAX`] tiến trình từ [`MIN_PCT`] trở lên, nhiều nhất trước.
pub(crate) fn pick_top(samples: impl IntoIterator<Item = Sample>) -> Vec<Sample> {
    let mut v: Vec<Sample> = samples
        .into_iter()
        .filter(|s| s.pct.is_finite() && s.pct >= MIN_PCT)
        .collect();
    v.sort_by(|a, b| b.pct.total_cmp(&a.pct).then(a.pid.cmp(&b.pid)));
    v.truncate(TOP_PROCS_MAX);
    v
}

/// Cắt chuỗi về `max` byte (ở ranh giới ký tự) và bỏ ký tự điều khiển, để
/// mọi giá trị đọc từ hệ thống đều qua được kiểm tra của `fm-proto`.
pub(crate) fn clean(s: &str, max: usize) -> String {
    let mut out: String = s.chars().filter(|c| !c.is_control()).collect();
    if out.len() > max {
        let mut end = max;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
    }
    out
}

pub(crate) fn to_proto(s: Sample, exe: Option<String>, user: Option<String>) -> Option<TopProc> {
    let name = clean(&s.name, fm_proto::agent::PROC_NAME_MAX_BYTES);
    let name = if name.is_empty() {
        format!("pid {}", s.pid)
    } else {
        name
    };
    TopProc::new(
        s.pid,
        name,
        exe.map(|e| clean(&e, fm_proto::agent::PROC_EXE_MAX_BYTES)),
        user.map(|u| clean(&u, fm_proto::agent::PROC_NAME_MAX_BYTES)),
        CpuPct::clamped(s.pct),
    )
    .ok()
}

/// UID thực từ dòng `Uid:` của `/proc/<pid>/status`.
pub(crate) fn status_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|uid| uid.parse().ok())
}

/// UID → tên từ nội dung `/etc/passwd`.
pub(crate) fn parse_passwd(text: &str) -> HashMap<u32, String> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split(':');
            let name = f.next()?;
            let uid = f.nth(1)?.parse().ok()?;
            (!name.is_empty()).then(|| (uid, name.to_owned()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(pid: u32, name: &str, pct: f32) -> Sample {
        Sample {
            pid,
            name: name.into(),
            pct,
        }
    }

    #[test]
    fn keeps_the_busiest_five_above_the_floor() {
        let top = pick_top([
            s(1, "a", 0.5),
            s(2, "b", 40.0),
            s(3, "c", 12.0),
            s(4, "d", f32::NAN),
            s(5, "e", 3.0),
            s(6, "f", 90.0),
            s(7, "g", 2.0),
            s(8, "h", 1.5),
        ]);
        let pids: Vec<u32> = top.iter().map(|s| s.pid).collect();
        assert_eq!(pids, [6, 2, 3, 5, 7]);
    }

    #[test]
    fn uid_and_passwd() {
        let status = "Name:\txmrig\nUmask:\t0022\nUid:\t1001\t1001\t1001\t1001\nGid:\t1001\n";
        assert_eq!(status_uid(status), Some(1001));
        assert_eq!(status_uid("Name: x\n"), None);
        let pw = parse_passwd(
            "root:x:0:0:root:/root:/bin/bash\nhung:x:1001:1001::/home/hung:/bin/bash\nbad\n",
        );
        assert_eq!(pw.get(&0).map(String::as_str), Some("root"));
        assert_eq!(pw.get(&1001).map(String::as_str), Some("hung"));
        assert_eq!(pw.len(), 2);
    }

    #[test]
    fn odd_names_still_pass_proto_checks() {
        let long = "x".repeat(300);
        let p = to_proto(
            s(42, "bad\u{7}name", 120.0),
            Some(format!("/tmp/{long}{long} (deleted)")),
            Some("hung".into()),
        )
        .unwrap();
        assert_eq!(p.name(), "badname");
        assert_eq!(p.cpu_pct().get(), 100.0);
        assert!(p.exe().unwrap().len() <= fm_proto::agent::PROC_EXE_MAX_BYTES);
        let p = to_proto(s(7, "\n", 5.0), None, None).unwrap();
        assert_eq!(p.name(), "pid 7");
        assert_eq!(clean("ệệệ", 4), "ệ");
    }
}
