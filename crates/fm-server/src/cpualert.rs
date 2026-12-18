//! Cảnh báo CPU cao bất thường kéo dài, để phát hiện sớm chương trình lỗi
//! (vòng lặp vô hạn) hoặc máy bị cài phần mềm đào coin.
//!
//! Mỗi heartbeat, [`Tracker`] (trong RAM, theo phiên kết nối) ghi nhận từ lúc
//! nào CPU toàn máy và từng tiến trình trong `top_procs` vượt ngưỡng. Rồi
//! [`sync`] đối chiếu với các cảnh báo đang mở trong `cpu_alerts`:
//!
//! - Một tiến trình (cùng pid và tên) trên [`PROC_PCT`]% CPU toàn máy liên tục
//!   từ [`PROC_MIN`] phút: mở cảnh báo `process`.
//! - CPU toàn máy trên [`TOTAL_PCT`]% liên tục từ [`TOTAL_MIN`] phút, mà máy
//!   chưa có cảnh báo `process` đang mở: mở cảnh báo `total`, quy cho tiến
//!   trình đứng đầu lúc đó.
//! - Tiến trình trong danh sách bỏ qua (`cpu_alert_ignores`) không mở cảnh
//!   báo, trừ khi có dấu hiệu đáng ngờ ([`suspicion`]).
//! - Cảnh báo đang mở tự đóng khi điều kiện không còn (tiến trình hết ngốn CPU
//!   hoặc đã thoát) suốt [`CLEAR_MIN`] phút.
//!
//! Heartbeat cách nhau quá [`GAP_S`] giây thì đếm lại từ đầu. Máy nối lại hoặc
//! server khởi động lại cũng đếm lại; cảnh báo đang mở từ trước vẫn giữ và
//! được đóng như thường khi máy gửi heartbeat đủ lâu mà không còn cao.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use fm_proto::{TopProc, TopProcs};
use sqlx::SqlitePool;

use crate::audit::{self, Actor};

/// CPU toàn máy trên mức này (%)…
pub const TOTAL_PCT: f32 = 90.0;
/// …liên tục chừng này phút thì cảnh báo.
pub const TOTAL_MIN: i64 = 15;
/// Một tiến trình trên mức này (% CPU toàn máy)…
pub const PROC_PCT: f32 = 70.0;
/// …liên tục chừng này phút thì cảnh báo.
pub const PROC_MIN: i64 = 10;
/// Điều kiện không còn suốt chừng này phút thì đóng cảnh báo.
pub const CLEAR_MIN: i64 = 5;
/// Hai heartbeat cách nhau quá chừng này (giây) thì không coi là liên tục.
pub const GAP_S: i64 = 90;
/// Độ dài tối đa (ký tự) của tên tiến trình trong danh sách bỏ qua.
pub const IGNORE_NAME_MAX_CHARS: usize = 64;

/// Tên (hoặc một phần tên) thường gặp của phần mềm đào coin và mã độc đào coin
/// trên Linux. So với tên tiến trình và tên file chạy, chữ thường.
const MINER_NAMES: &[&str] = &[
    "xmrig",
    "xmr-stak",
    "minerd",
    "cpuminer",
    "ccminer",
    "kdevtmpfsi",
    "kinsing",
    "nbminer",
    "t-rex",
    "lolminer",
    "phoenixminer",
    "ethminer",
    "nanominer",
    "srbminer",
    "teamredminer",
    "gminer",
    "xmrminer",
    "cryptonight",
    "randomx",
];

/// Tên luồng nhân hay bị mã độc mượn để trốn trong `ps`/`top`. Luồng nhân thật
/// không có file chạy (`exe`).
const KERNEL_THREAD_NAMES: &[&str] = &[
    "kworker",
    "kthreadd",
    "ksoftirqd",
    "kswapd",
    "migration",
    "rcu_",
    "watchdog",
    "kauditd",
    "khugepaged",
];

/// Lý do tiến trình đáng ngờ (đào coin, mã độc), hoặc `None`.
pub fn suspicion(name: &str, exe: Option<&str>) -> Option<&'static str> {
    if let Some(exe) = exe {
        if exe.ends_with(" (deleted)") {
            return Some("file chạy đã bị xóa khỏi đĩa");
        }
        if ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/"]
            .iter()
            .any(|p| exe.starts_with(p))
        {
            return Some("chạy từ thư mục tạm");
        }
        if exe.split('/').any(|part| part.starts_with('.')) {
            return Some("chạy từ thư mục hoặc file ẩn");
        }
    }
    let name_l = name.to_lowercase();
    let base_l = exe
        .and_then(|e| e.rsplit('/').next())
        .unwrap_or_default()
        .to_lowercase();
    if MINER_NAMES
        .iter()
        .any(|m| name_l.contains(m) || base_l.contains(m))
    {
        return Some("tên giống phần mềm đào coin");
    }
    if exe.is_some()
        && (name_l.starts_with('[') || KERNEL_THREAD_NAMES.iter().any(|k| name_l.starts_with(k)))
    {
        return Some("mượn tên luồng nhân nhưng có file chạy");
    }
    None
}

/// Tổng, số mẫu và đỉnh của %CPU qua các heartbeat.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Stats {
    pub sum: f64,
    pub samples: i64,
    pub peak: f32,
}

impl Stats {
    fn add(&mut self, pct: f32) {
        self.sum += f64::from(pct);
        self.samples += 1;
        self.peak = self.peak.max(pct);
    }
}

/// Khóa nhận diện một tiến trình: pid và tên (pid có thể được dùng lại).
pub type ProcKey = (u32, String);

#[derive(Debug, Clone)]
struct ProcRun {
    since: i64,
    stats: Stats,
    proc: TopProc,
}

/// Một tiến trình đang trên ngưỡng.
#[derive(Debug, Clone)]
pub struct HotProc {
    pub since: i64,
    pub stats: Stats,
    pub proc: TopProc,
}

impl HotProc {
    pub fn key(&self) -> ProcKey {
        (self.proc.pid(), self.proc.name().to_owned())
    }
}

/// Kết quả xét một heartbeat.
#[derive(Debug, Clone, Default)]
pub struct Observation {
    pub at: i64,
    /// %CPU toàn máy của heartbeat này.
    pub total_pct: f32,
    /// Đầu phiên theo dõi (máy nối lại, hoặc sau một khoảng mất heartbeat).
    pub watching_since: i64,
    /// Tiến trình đang trên ngưỡng, kèm lúc bắt đầu (có thể chưa đủ lâu).
    pub hot_procs: Vec<HotProc>,
    /// CPU toàn máy đang trên ngưỡng từ lúc này, kèm số liệu.
    pub total_since: Option<(i64, Stats)>,
    /// Tiến trình đứng đầu của heartbeat này (agent cũ: không có).
    pub top: Option<TopProc>,
}

impl Observation {
    /// Tiến trình đã trên ngưỡng đủ lâu để mở cảnh báo.
    pub fn due_procs(&self) -> impl Iterator<Item = &HotProc> {
        self.hot_procs
            .iter()
            .filter(|h| self.at - h.since >= PROC_MIN * 60)
    }

    /// CPU toàn máy đã trên ngưỡng đủ lâu để mở cảnh báo.
    pub fn total_due(&self) -> Option<(i64, Stats)> {
        self.total_since
            .filter(|(since, _)| self.at - since >= TOTAL_MIN * 60)
    }

    fn proc_hot(&self, pid: u32, name: &str) -> Option<&HotProc> {
        self.hot_procs
            .iter()
            .find(|h| h.proc.pid() == pid && h.proc.name() == name)
    }
}

/// Theo dõi một máy trong một phiên kết nối.
#[derive(Debug, Clone, Default)]
pub struct Tracker {
    watching_since: Option<i64>,
    last_at: Option<i64>,
    total: Option<(i64, Stats)>,
    procs: HashMap<ProcKey, ProcRun>,
}

impl Tracker {
    pub fn observe(&mut self, at: i64, total_pct: f32, top: Option<&TopProcs>) -> Observation {
        if self
            .last_at
            .is_none_or(|last| at - last > GAP_S || at < last)
        {
            *self = Self {
                watching_since: Some(at),
                ..Self::default()
            };
        }
        self.last_at = Some(at);

        if total_pct > TOTAL_PCT {
            self.total
                .get_or_insert((at, Stats::default()))
                .1
                .add(total_pct);
        } else {
            self.total = None;
        }

        let procs = top.map(TopProcs::as_slice).unwrap_or_default();
        let mut seen = HashSet::new();
        for p in procs {
            let pct = p.cpu_pct().get();
            if pct <= PROC_PCT {
                continue;
            }
            let key = (p.pid(), p.name().to_owned());
            let run = self.procs.entry(key.clone()).or_insert_with(|| ProcRun {
                since: at,
                stats: Stats::default(),
                proc: p.clone(),
            });
            run.stats.add(pct);
            run.proc = p.clone();
            seen.insert(key);
        }
        self.procs.retain(|k, _| seen.contains(k));

        let mut hot_procs: Vec<HotProc> = self
            .procs
            .values()
            .map(|r| HotProc {
                since: r.since,
                stats: r.stats,
                proc: r.proc.clone(),
            })
            .collect();
        hot_procs.sort_by_key(|h| (h.since, h.proc.pid()));
        Observation {
            at,
            total_pct,
            watching_since: self.watching_since.unwrap_or(at),
            hot_procs,
            total_since: self.total,
            top: procs.first().cloned(),
        }
    }
}

/// Bộ theo dõi của mọi máy online. Rẻ để clone (chung một bảng).
#[derive(Debug, Clone, Default)]
pub struct Watch {
    inner: Arc<Mutex<HashMap<i64, Tracker>>>,
}

impl Watch {
    /// Máy vừa online hoặc offline: đếm lại từ đầu.
    pub fn reset(&self, machine_id: i64) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&machine_id);
    }

    pub fn observe(
        &self,
        machine_id: i64,
        at: i64,
        total_pct: f32,
        top: Option<&TopProcs>,
    ) -> Observation {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(machine_id)
            .or_default()
            .observe(at, total_pct, top)
    }
}

/// Một mục trong danh sách bỏ qua.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ignore {
    pub name: String,
    pub tag: Option<String>,
}

/// Tiến trình `name` có được bỏ qua trên máy mang các tag `tags` không.
pub fn ignored(ignores: &[Ignore], tags: &[String], name: &str) -> bool {
    ignores.iter().any(|i| {
        i.name.eq_ignore_ascii_case(name) && i.tag.as_ref().is_none_or(|t| tags.contains(t))
    })
}

/// Một cảnh báo đang mở (chỉ các cột cần để đối chiếu).
#[derive(Debug, Clone, PartialEq)]
struct OpenAlert {
    id: i64,
    kind: String,
    pid: Option<i64>,
    proc_name: Option<String>,
    last_hot_at: i64,
}

/// Việc cần làm với DB sau một heartbeat (tính thuần, để test).
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    /// Cảnh báo đang mở vẫn còn cao: cộng mẫu này vào số liệu.
    StillHot { id: i64, pct: f32 },
    /// Đóng cảnh báo.
    Close { id: i64 },
    /// Mở cảnh báo mới.
    Open(NewAlert),
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewAlert {
    pub kind: &'static str,
    pub proc: Option<TopProc>,
    pub suspicious: Option<&'static str>,
    pub started_at: i64,
    pub stats: Stats,
}

fn plan(obs: &Observation, open: &[OpenAlert], ignore: impl Fn(&TopProc) -> bool) -> Vec<Change> {
    let mut out = Vec::new();
    let mut open_procs: HashSet<(i64, &str)> = HashSet::new();
    let mut total_open = false;
    for a in open {
        let hot_pct = match (a.kind.as_str(), a.pid, a.proc_name.as_deref()) {
            ("process", Some(pid), Some(name)) => {
                open_procs.insert((pid, name));
                u32::try_from(pid)
                    .ok()
                    .and_then(|pid| obs.proc_hot(pid, name))
                    .map(|h| h.proc.cpu_pct().get())
            }
            _ => {
                total_open = true;
                (obs.total_pct > TOTAL_PCT).then_some(obs.total_pct)
            }
        };
        if let Some(pct) = hot_pct {
            out.push(Change::StillHot { id: a.id, pct });
        } else if obs.at - a.last_hot_at.max(obs.watching_since) >= CLEAR_MIN * 60 {
            out.push(Change::Close { id: a.id });
        }
    }

    let mut opened_proc = false;
    for h in obs.due_procs() {
        let pid = i64::from(h.proc.pid());
        if open_procs.contains(&(pid, h.proc.name())) {
            continue;
        }
        let suspicious = suspicion(h.proc.name(), h.proc.exe());
        if suspicious.is_none() && ignore(&h.proc) {
            continue;
        }
        out.push(Change::Open(NewAlert {
            kind: "process",
            proc: Some(h.proc.clone()),
            suspicious,
            started_at: h.since,
            stats: h.stats,
        }));
        opened_proc = true;
    }

    let any_proc_open = opened_proc || !open_procs.is_empty();
    if let Some((since, stats)) = obs.total_due()
        && !total_open
        && !any_proc_open
    {
        let suspicious = obs.top.as_ref().and_then(|p| suspicion(p.name(), p.exe()));
        let skip = suspicious.is_none() && obs.top.as_ref().is_some_and(&ignore);
        if !skip {
            out.push(Change::Open(NewAlert {
                kind: "total",
                proc: obs.top.clone(),
                suspicious,
                started_at: since,
                stats,
            }));
        }
    }
    out
}

/// Đối chiếu một heartbeat với các cảnh báo đang mở của máy và ghi thay đổi.
/// Trả `true` nếu có cảnh báo được mở hoặc đóng (trang web cần tải lại).
pub async fn sync(pool: &SqlitePool, machine_id: i64, obs: &Observation) -> anyhow::Result<bool> {
    let open: Vec<OpenAlert> = sqlx::query_as!(
        OpenAlert,
        r#"SELECT id AS "id!", kind, pid, proc_name, last_hot_at FROM cpu_alerts
           WHERE machine_id = ? AND ended_at IS NULL"#,
        machine_id
    )
    .fetch_all(pool)
    .await?;
    // Chỉ đọc danh sách bỏ qua khi có thứ sắp mở cảnh báo (hiếm).
    let need_ignores = obs.due_procs().next().is_some() || obs.total_due().is_some();
    let (ignores, tags) = if need_ignores {
        let ignores = sqlx::query_as!(
            Ignore,
            "SELECT proc_name AS name, tag FROM cpu_alert_ignores"
        )
        .fetch_all(pool)
        .await?;
        let tags = sqlx::query_scalar!("SELECT tags FROM machines WHERE id = ?", machine_id)
            .fetch_optional(pool)
            .await?
            .map(|t| crate::tags::from_json(machine_id, &t))
            .unwrap_or_default();
        (ignores, tags)
    } else {
        (Vec::new(), Vec::new())
    };
    let changes = plan(obs, &open, |p| ignored(&ignores, &tags, p.name()));
    if changes.is_empty() {
        return Ok(false);
    }

    let mut changed = false;
    let mut tx = pool.begin().await?;
    for c in changes {
        match c {
            Change::StillHot { id, pct } => {
                let pct = f64::from(pct);
                sqlx::query!(
                    "UPDATE cpu_alerts SET last_hot_at = ?, cpu_sum = cpu_sum + ?,
                         samples = samples + 1, cpu_peak = MAX(cpu_peak, ?)
                     WHERE id = ?",
                    obs.at,
                    pct,
                    pct,
                    id
                )
                .execute(&mut *tx)
                .await?;
            }
            Change::Close { id } => {
                sqlx::query!(
                    "UPDATE cpu_alerts SET ended_at = ? WHERE id = ? AND ended_at IS NULL",
                    obs.at,
                    id
                )
                .execute(&mut *tx)
                .await?;
                tracing::info!(machine_id, alert_id = id, "CPU alert cleared");
                changed = true;
            }
            Change::Open(a) => {
                let pid = a.proc.as_ref().map(|p| i64::from(p.pid()));
                let name = a.proc.as_ref().map(|p| p.name().to_owned());
                let exe = a.proc.as_ref().and_then(|p| p.exe().map(str::to_owned));
                let user = a.proc.as_ref().and_then(|p| p.user().map(str::to_owned));
                let peak = f64::from(a.stats.peak);
                let id = sqlx::query_scalar!(
                    r#"INSERT INTO cpu_alerts
                           (machine_id, kind, pid, proc_name, exe, proc_user, suspicious,
                            started_at, opened_at, last_hot_at, cpu_sum, samples, cpu_peak)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       RETURNING id AS "id!""#,
                    machine_id,
                    a.kind,
                    pid,
                    name,
                    exe,
                    user,
                    a.suspicious,
                    a.started_at,
                    obs.at,
                    obs.at,
                    a.stats.sum,
                    a.stats.samples,
                    peak,
                )
                .fetch_one(&mut *tx)
                .await?;
                tracing::warn!(
                    machine_id,
                    alert_id = id,
                    kind = a.kind,
                    pid,
                    process = name.as_deref().unwrap_or("-"),
                    exe = exe.as_deref().unwrap_or("-"),
                    suspicious = a.suspicious.unwrap_or("-"),
                    "sustained high CPU"
                );
                changed = true;
            }
        }
    }
    tx.commit().await?;
    Ok(changed)
}

/// Admin đánh dấu đã xem cảnh báo; ghi `cpu_alert.ack`. Trả `machine_id`, hoặc
/// `None` nếu không có cảnh báo này hoặc đã được xem.
pub async fn ack(
    pool: &SqlitePool,
    id: i64,
    user_id: i64,
    now: i64,
) -> anyhow::Result<Option<i64>> {
    let mut tx = pool.begin().await?;
    let row = sqlx::query!(
        "UPDATE cpu_alerts SET ack_by = ?, ack_at = ? WHERE id = ? AND ack_at IS NULL
         RETURNING machine_id, kind, proc_name",
        user_id,
        now,
        id
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    audit::record(
        &mut tx,
        now,
        Actor::User(user_id),
        "cpu_alert.ack",
        Some(&format!("machine:{}", row.machine_id)),
        &serde_json::json!({ "alert_id": id, "kind": row.kind, "process": row.proc_name }),
    )
    .await?;
    tx.commit().await?;
    Ok(Some(row.machine_id))
}

/// Tên tiến trình cho danh sách bỏ qua: bỏ khoảng trắng hai đầu, 1–64 ký tự,
/// không có ký tự điều khiển hay `/` (là tên, không phải đường dẫn).
pub fn normalize_ignore_name(raw: &str) -> Result<String, &'static str> {
    let name = raw.trim();
    if name.is_empty() {
        return Err("chưa nhập tên tiến trình");
    }
    if name.chars().count() > IGNORE_NAME_MAX_CHARS {
        return Err("tên tiến trình dài quá 64 ký tự");
    }
    if name.chars().any(|c| c.is_control() || c == '/') {
        return Err("tên tiến trình không được chứa ký tự điều khiển hay dấu /");
    }
    Ok(name.to_owned())
}

/// Thêm tiến trình vào danh sách bỏ qua và ghi `cpu_alert.ignore_add`. Trả
/// `false` nếu đã có (cùng tên, cùng phạm vi).
pub async fn add_ignore(
    pool: &SqlitePool,
    name: &str,
    tag: Option<&str>,
    user_id: i64,
    now: i64,
) -> anyhow::Result<bool> {
    let mut tx = pool.begin().await?;
    let id = sqlx::query_scalar!(
        r#"INSERT INTO cpu_alert_ignores (proc_name, tag, created_by, created_at)
           VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING RETURNING id AS "id!""#,
        name,
        tag,
        user_id,
        now
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(id) = id else {
        return Ok(false);
    };
    audit::record(
        &mut tx,
        now,
        Actor::User(user_id),
        "cpu_alert.ignore_add",
        Some(&format!("cpu_ignore:{id}")),
        &serde_json::json!({ "process": name, "tag": tag }),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Xóa một mục khỏi danh sách bỏ qua và ghi `cpu_alert.ignore_delete`.
pub async fn delete_ignore(
    pool: &SqlitePool,
    id: i64,
    user_id: i64,
    now: i64,
) -> anyhow::Result<bool> {
    let mut tx = pool.begin().await?;
    let row = sqlx::query!(
        "DELETE FROM cpu_alert_ignores WHERE id = ? RETURNING proc_name, tag",
        id
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Ok(false);
    };
    audit::record(
        &mut tx,
        now,
        Actor::User(user_id),
        "cpu_alert.ignore_delete",
        Some(&format!("cpu_ignore:{id}")),
        &serde_json::json!({ "process": row.proc_name, "tag": row.tag }),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use fm_proto::CpuPct;

    use super::*;

    fn p(pid: u32, name: &str, exe: Option<&str>, pct: f32) -> TopProc {
        TopProc::new(
            pid,
            name.into(),
            exe.map(Into::into),
            None,
            CpuPct::new(pct).unwrap(),
        )
        .unwrap()
    }

    fn procs(v: Vec<TopProc>) -> TopProcs {
        TopProcs::new(v).unwrap()
    }

    /// Gửi heartbeat mỗi 30 giây từ `from` tới `to` (tính cả hai đầu).
    fn feed(t: &mut Tracker, from: i64, to: i64, total: f32, top: &TopProcs) -> Observation {
        let mut obs = Observation::default();
        for at in (from..=to).step_by(30) {
            obs = t.observe(at, total, Some(top));
        }
        obs
    }

    #[test]
    fn suspicious_processes() {
        assert_eq!(suspicion("bash", Some("/usr/bin/bash")), None);
        assert_eq!(suspicion("kworker/0:1", None), None);
        assert!(suspicion("x", Some("/usr/bin/x (deleted)")).is_some());
        assert!(suspicion("x", Some("/tmp/x")).is_some());
        assert!(suspicion("x", Some("/dev/shm/x")).is_some());
        assert!(suspicion("x", Some("/home/a/.cache/.x/x")).is_some());
        assert!(suspicion("XMRig", Some("/opt/tools/XMRig")).is_some());
        assert!(suspicion("svc", Some("/usr/local/bin/kdevtmpfsi")).is_some());
        assert!(suspicion("kworker/0:1", Some("/usr/sbin/kworker")).is_some());
        assert!(suspicion("[kthreadd]", Some("/usr/bin/k")).is_some());
    }

    #[test]
    fn process_alert_after_ten_minutes() {
        let mut t = Tracker::default();
        let top = procs(vec![p(42, "buggy", Some("/usr/bin/buggy"), 75.0)]);
        // 9 phút 30 giây: chưa đủ.
        let obs = feed(&mut t, 0, 9 * 60 + 30, 80.0, &top);
        assert_eq!(obs.due_procs().count(), 0);
        let obs = t.observe(10 * 60, 80.0, Some(&top));
        let due: Vec<_> = obs.due_procs().collect();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].since, 0);
        assert_eq!(due[0].stats.samples, 21);
        assert_eq!(due[0].stats.peak, 75.0);
        // CPU toàn máy 80% không đủ cho cảnh báo total.
        assert!(obs.total_due().is_none());

        let changes = plan(&obs, &[], |_| false);
        assert!(matches!(
            &changes[..],
            [Change::Open(NewAlert {
                kind: "process",
                suspicious: None,
                started_at: 0,
                ..
            })]
        ));
    }

    #[test]
    fn exactly_seventy_or_a_dip_restarts_the_count() {
        let mut t = Tracker::default();
        let hot = procs(vec![p(42, "buggy", None, 71.0)]);
        let edge = procs(vec![p(42, "buggy", None, 70.0)]);
        feed(&mut t, 0, 5 * 60, 75.0, &hot);
        t.observe(5 * 60 + 30, 75.0, Some(&edge));
        let obs = feed(&mut t, 6 * 60, 15 * 60 + 30, 75.0, &hot);
        assert_eq!(obs.due_procs().count(), 0);
        let obs = t.observe(16 * 60, 75.0, Some(&hot));
        assert_eq!(obs.due_procs().count(), 1);
    }

    #[test]
    fn a_new_pid_or_a_heartbeat_gap_restarts_the_count() {
        let mut t = Tracker::default();
        feed(&mut t, 0, 9 * 60, 75.0, &procs(vec![p(1, "a", None, 80.0)]));
        let obs = t.observe(9 * 60 + 30, 75.0, Some(&procs(vec![p(2, "a", None, 80.0)])));
        assert_eq!(obs.hot_procs[0].since, 9 * 60 + 30);

        let mut t = Tracker::default();
        let top = procs(vec![p(1, "a", None, 80.0)]);
        feed(&mut t, 0, 5 * 60, 75.0, &top);
        // Mất 2 phút heartbeat.
        let obs = feed(&mut t, 7 * 60, 16 * 60, 75.0, &top);
        assert_eq!(obs.watching_since, 7 * 60);
        assert_eq!(obs.due_procs().count(), 0);
    }

    #[test]
    fn total_alert_after_fifteen_minutes_names_the_top_process() {
        let mut t = Tracker::default();
        // Nhiều tiến trình cùng ngốn, không cái nào trên 70%.
        let top = procs(vec![
            p(10, "make", Some("/usr/bin/make"), 40.0),
            p(11, "cc1", Some("/usr/lib/gcc/cc1"), 35.0),
        ]);
        let obs = feed(&mut t, 0, 14 * 60 + 30, 95.0, &top);
        assert!(obs.total_due().is_none());
        let obs = t.observe(15 * 60, 95.0, Some(&top));
        let changes = plan(&obs, &[], |_| false);
        match &changes[..] {
            [Change::Open(a)] => {
                assert_eq!(a.kind, "total");
                assert_eq!(a.proc.as_ref().unwrap().name(), "make");
                assert_eq!(a.stats.samples, 31);
            }
            other => panic!("{other:?}"),
        }
        // Agent cũ (không có top_procs) vẫn có cảnh báo total.
        let mut t = Tracker::default();
        let mut obs = Observation::default();
        for at in (0..=15 * 60).step_by(30) {
            obs = t.observe(at, 99.0, None);
        }
        let changes = plan(&obs, &[], |_| false);
        assert!(matches!(
            &changes[..],
            [Change::Open(NewAlert {
                kind: "total",
                proc: None,
                ..
            })]
        ));
    }

    #[test]
    fn ignore_list_skips_unless_suspicious() {
        let mut t = Tracker::default();
        let top = procs(vec![
            p(1, "blender", Some("/usr/bin/blender"), 95.0),
            p(2, "xmrig", Some("/opt/xmrig"), 1.0),
        ]);
        let obs = feed(&mut t, 0, 20 * 60, 99.0, &top);
        let ignore_blender = |p: &TopProc| p.name() == "blender";
        assert!(plan(&obs, &[], ignore_blender).is_empty());

        let mut t = Tracker::default();
        let top = procs(vec![p(1, "blender", Some("/tmp/.x/blender"), 95.0)]);
        let obs = feed(&mut t, 0, 20 * 60, 99.0, &top);
        let changes = plan(&obs, &[], ignore_blender);
        assert!(matches!(
            &changes[..],
            [Change::Open(NewAlert {
                kind: "process",
                suspicious: Some(_),
                ..
            })]
        ));

        let ig = vec![
            Ignore {
                name: "Blender".into(),
                tag: None,
            },
            Ignore {
                name: "make".into(),
                tag: Some("dev".into()),
            },
        ];
        assert!(ignored(&ig, &[], "blender"));
        assert!(!ignored(&ig, &["kế toán".into()], "make"));
        assert!(ignored(&ig, &["dev".into()], "make"));
    }

    fn open(id: i64, kind: &str, pid: Option<i64>, name: Option<&str>, last: i64) -> OpenAlert {
        OpenAlert {
            id,
            kind: kind.into(),
            pid,
            proc_name: name.map(Into::into),
            last_hot_at: last,
        }
    }

    #[test]
    fn open_alerts_stay_open_while_hot_and_close_after_five_quiet_minutes() {
        let mut t = Tracker::default();
        let top = procs(vec![p(42, "buggy", None, 80.0)]);
        let obs = feed(&mut t, 0, 20 * 60, 85.0, &top);
        let a = open(7, "process", Some(42), Some("buggy"), 20 * 60 - 30);
        // Vẫn cao: chỉ cập nhật số liệu, không mở thêm (kể cả total).
        assert_eq!(
            plan(&obs, std::slice::from_ref(&a), |_| false),
            [Change::StillHot { id: 7, pct: 80.0 }]
        );
        // Tiến trình thoát: chưa đủ 5 phút thì vẫn mở.
        let quiet = procs(vec![]);
        let obs = feed(&mut t, 20 * 60 + 30, 24 * 60 + 30, 10.0, &quiet);
        let a = open(7, "process", Some(42), Some("buggy"), 20 * 60);
        assert!(plan(&obs, std::slice::from_ref(&a), |_| false).is_empty());
        let obs = t.observe(25 * 60, 10.0, Some(&quiet));
        assert_eq!(plan(&obs, &[a], |_| false), [Change::Close { id: 7 }]);
    }

    #[test]
    fn after_reconnect_quiet_time_counts_from_the_new_session() {
        // Cảnh báo mở trước khi server khởi động lại; last_hot_at đã cũ.
        let mut t = Tracker::default();
        let obs = t.observe(100_000, 5.0, Some(&procs(vec![])));
        let a = open(3, "total", None, None, 1_000);
        assert!(plan(&obs, std::slice::from_ref(&a), |_| false).is_empty());
        let obs = feed(&mut t, 100_030, 100_000 + 5 * 60, 5.0, &procs(vec![]));
        assert_eq!(plan(&obs, &[a], |_| false), [Change::Close { id: 3 }]);
    }

    #[test]
    fn ignore_names_are_validated() {
        assert_eq!(normalize_ignore_name("  blender ").unwrap(), "blender");
        assert!(normalize_ignore_name("").is_err());
        assert!(normalize_ignore_name("/usr/bin/x").is_err());
        assert!(normalize_ignore_name(&"x".repeat(65)).is_err());
        assert!(normalize_ignore_name("a\tb").is_err());
    }
}
