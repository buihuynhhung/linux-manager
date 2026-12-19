//! Cảnh báo CPU cao bất thường kéo dài, để phát hiện sớm chương trình lỗi
//! (vòng lặp vô hạn) hoặc máy bị cài phần mềm đào coin, mà không báo nhầm khi
//! lập trình viên đang build, chạy Docker hay test.
//!
//! Mỗi heartbeat, [`Tracker`] (trong RAM, theo phiên kết nối) ghi nhận từ lúc
//! nào CPU toàn máy và từng tiến trình trong `top_procs` vượt ngưỡng. Rồi
//! [`sync`] đối chiếu với các cảnh báo đang mở trong `cpu_alerts`.
//!
//! Khi nào mở cảnh báo:
//! - Tiến trình đáng ngờ ([`suspicion`]) trên [`SUSPICIOUS_PCT`]% CPU toàn máy
//!   liên tục [`SUSPICIOUS_MIN`] phút: cảnh báo `process`, mức `suspicious`.
//! - Một tiến trình (cùng pid và tên) trên [`PROC_PCT`]% liên tục [`PROC_MIN`]
//!   phút: cảnh báo `process`.
//! - CPU toàn máy trên [`TOTAL_PCT`]% liên tục [`TOTAL_MIN`] phút, mà máy chưa
//!   có cảnh báo `process` đang mở: cảnh báo `total`, quy cho tiến trình đứng
//!   đầu lúc đó.
//!
//! Mức ([`Level`]) của cảnh báo không đáng ngờ: `warn` (cần chú ý) khi không
//! ai dùng máy (không thao tác từ [`AWAY_MIN`] phút, khóa màn hình hoặc không
//! đăng nhập), hoặc khi CPU cao đã kéo dài [`ACTIVE_MAX_MIN`] phút dù người
//! dùng đang làm việc; còn lại là `info` (chỉ ghi nhận). Công cụ lập trình
//! quen thuộc ([`dev_tool`]) luôn là `info`. Cảnh báo `info` đang mở được nâng
//! lên `warn` khi điều kiện đổi; không bao giờ hạ mức.
//!
//! Tiến trình trong danh sách bỏ qua (`cpu_alert_ignores`) không mở cảnh báo,
//! trừ khi đáng ngờ. Cảnh báo đang mở tự đóng khi không còn vượt ngưỡng suốt
//! [`CLEAR_MIN`] phút.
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
/// Tiến trình đáng ngờ trên mức này (%)…
pub const SUSPICIOUS_PCT: f32 = 50.0;
/// …liên tục chừng này phút thì cảnh báo.
pub const SUSPICIOUS_MIN: i64 = 5;
/// Người dùng không thao tác từ chừng này phút thì coi là không dùng máy.
pub const AWAY_MIN: i64 = 15;
/// Người dùng đang làm việc mà CPU cao kéo dài chừng này phút thì vẫn cần chú ý.
pub const ACTIVE_MAX_MIN: i64 = 60;
/// Điều kiện không còn suốt chừng này phút thì đóng cảnh báo.
pub const CLEAR_MIN: i64 = 5;
/// Hai heartbeat cách nhau quá chừng này (giây) thì không coi là liên tục.
pub const GAP_S: i64 = 90;
/// Độ dài tối đa (ký tự) của tên tiến trình trong danh sách bỏ qua.
pub const IGNORE_NAME_MAX_CHARS: usize = 64;

/// Mức của cảnh báo, thấp tới cao.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Chỉ ghi nhận (người dùng đang làm việc, hoặc công cụ lập trình).
    Info,
    /// Cần chú ý.
    Warn,
    /// Đáng ngờ: có dấu hiệu đào coin hoặc mã độc.
    Suspicious,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Suspicious => "suspicious",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "info" => Self::Info,
            "suspicious" => Self::Suspicious,
            _ => Self::Warn,
        }
    }
}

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

/// Thư mục do gói hệ thống hoặc trình cài phần mềm quản lý.
const SYSTEM_DIRS: &[&str] = &["/usr/", "/opt/", "/snap/", "/nix/store/"];

/// Thư mục ẩn trong thư mục nhà mà bộ công cụ lập trình hay cài vào
/// (rustup, nvm, pyenv, SDKMAN, VS Code Server, JetBrains…).
const HOME_TOOL_DIRS: &[&str] = &[
    ".cargo/",
    ".rustup/",
    ".nvm/",
    ".volta/",
    ".bun/",
    ".deno/",
    ".npm/",
    ".yarn/",
    ".local/share/",
    ".local/bin/",
    ".local/lib/",
    ".sdkman/",
    ".jdks/",
    ".gradle/",
    ".m2/",
    ".pyenv/",
    ".conda/",
    ".dotnet/",
    ".vscode-server/",
    ".vscode/",
    ".cursor-server/",
    ".cache/JetBrains/",
    ".cache/ms-playwright/",
    ".platformio/",
    ".espressif/",
    ".arduino15/",
];

/// Công cụ lập trình quen thuộc (trình biên dịch, build, runtime, Docker).
/// So đúng tên tiến trình, chữ thường; `python3.12`… khớp qua tiền tố.
const DEV_TOOLS: &[&str] = &[
    "cc1",
    "cc1plus",
    "cc1obj",
    "gcc",
    "g++",
    "cc",
    "c++",
    "clang",
    "clang++",
    "clangd",
    "ld",
    "ld.lld",
    "ld.gold",
    "lld",
    "mold",
    "as",
    "make",
    "cmake",
    "ninja",
    "rustc",
    "cargo",
    "rust-analyzer",
    "go",
    "gopls",
    "compile",
    "java",
    "javac",
    "node",
    "npm",
    "npx",
    "deno",
    "bun",
    "esbuild",
    "python",
    "python3",
    "dotnet",
    "php",
    "ruby",
    "dockerd",
    "containerd",
    "buildkitd",
    "containerd-shim-runc-v2",
    "qemu-system-x86_64",
    "code",
    "cpptools",
];

/// Phần đường dẫn sau thư mục nhà (`/home/<user>/` hoặc `/root/`).
fn in_home(exe: &str) -> Option<&str> {
    if let Some(rest) = exe.strip_prefix("/root/") {
        return Some(rest);
    }
    let rest = exe.strip_prefix("/home/")?;
    rest.split_once('/').map(|(_, r)| r)
}

/// Có thành phần ẩn (`.x`) đáng ngờ không. Bỏ qua thư mục bộ công cụ quen
/// thuộc trong thư mục nhà (chỉ xét phần sau nó) và môi trường ảo `.venv`.
fn hidden_part(exe: &str) -> bool {
    let tail = match in_home(exe) {
        Some(rest) => HOME_TOOL_DIRS
            .iter()
            .find_map(|d| rest.strip_prefix(d))
            .unwrap_or(rest),
        None => exe,
    };
    tail.split('/')
        .any(|part| part.starts_with('.') && part != ".venv")
}

/// File chạy nằm ở chỗ chuẩn: thư mục hệ thống, hoặc bộ công cụ trong thư mục
/// nhà, hoặc môi trường ảo Python.
fn standard_location(exe: &str) -> bool {
    if SYSTEM_DIRS.iter().any(|d| exe.starts_with(d)) {
        return true;
    }
    in_home(exe).is_some_and(|rest| {
        HOME_TOOL_DIRS.iter().any(|d| rest.starts_with(d)) || rest.contains("/.venv/bin/")
    }) && !hidden_part(exe)
}

/// Lý do tiến trình đáng ngờ (đào coin, mã độc), hoặc `None`.
pub fn suspicion(name: &str, exe: Option<&str>) -> Option<&'static str> {
    if let Some(exe) = exe {
        if let Some(path) = exe.strip_suffix(" (deleted)") {
            // Gói vừa được nâng cấp trong lúc chương trình đang chạy cũng để
            // lại file đã xóa, nhưng nằm trong thư mục hệ thống.
            if !SYSTEM_DIRS.iter().any(|d| path.starts_with(d)) {
                return Some("file chạy đã bị xóa khỏi đĩa");
            }
        }
        // `go run` biên dịch rồi chạy từ /tmp/go-build…
        if ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/"]
            .iter()
            .any(|p| exe.starts_with(p))
            && !exe.starts_with("/tmp/go-build")
        {
            return Some("chạy từ thư mục tạm");
        }
        if hidden_part(exe) {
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

/// Công cụ lập trình quen thuộc chạy từ chỗ chuẩn (không đổi tên để trốn).
pub fn dev_tool(name: &str, exe: Option<&str>) -> bool {
    let name_l = name.to_lowercase();
    let known = DEV_TOOLS.contains(&name_l.as_str()) || name_l.starts_with("python3.");
    known && exe.is_some_and(standard_location) && suspicion(name, exe).is_none()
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
    since_high: Option<i64>,
    stats: Stats,
    proc: TopProc,
}

/// Một tiến trình đang trên [`SUSPICIOUS_PCT`]%.
#[derive(Debug, Clone)]
pub struct HotProc {
    /// Từ lúc nào liên tục trên [`SUSPICIOUS_PCT`]%.
    pub since: i64,
    /// Từ lúc nào liên tục trên [`PROC_PCT`]% (nếu đang trên).
    pub since_high: Option<i64>,
    pub stats: Stats,
    pub proc: TopProc,
    pub suspicious: Option<&'static str>,
}

impl HotProc {
    /// Đã đủ lâu để mở cảnh báo chưa.
    fn due(&self, at: i64) -> bool {
        (self.suspicious.is_some() && at - self.since >= SUSPICIOUS_MIN * 60)
            || self.since_high.is_some_and(|s| at - s >= PROC_MIN * 60)
    }
}

/// Kết quả xét một heartbeat.
#[derive(Debug, Clone, Default)]
pub struct Observation {
    pub at: i64,
    /// %CPU toàn máy của heartbeat này.
    pub total_pct: f32,
    /// Không ai dùng máy (theo heartbeat này).
    pub user_away: bool,
    /// Đầu phiên theo dõi (máy nối lại, hoặc sau một khoảng mất heartbeat).
    pub watching_since: i64,
    /// Tiến trình đang trên [`SUSPICIOUS_PCT`]%, kèm lúc bắt đầu.
    pub hot_procs: Vec<HotProc>,
    /// CPU toàn máy đang trên ngưỡng từ lúc này, kèm số liệu.
    pub total_since: Option<(i64, Stats)>,
    /// Tiến trình đứng đầu của heartbeat này (agent cũ: không có).
    pub top: Option<TopProc>,
}

impl Observation {
    /// Tiến trình đã vượt ngưỡng đủ lâu để mở cảnh báo.
    pub fn due_procs(&self) -> impl Iterator<Item = &HotProc> {
        self.hot_procs.iter().filter(|h| h.due(self.at))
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

    /// Mức cho cảnh báo không đáng ngờ đã vượt ngưỡng từ `since`.
    fn level(&self, since: i64, dev_tool: bool) -> Level {
        if dev_tool {
            Level::Info
        } else if self.user_away || self.at - since >= ACTIVE_MAX_MIN * 60 {
            Level::Warn
        } else {
            Level::Info
        }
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
    pub fn observe(
        &mut self,
        at: i64,
        total_pct: f32,
        top: Option<&TopProcs>,
        user_away: bool,
    ) -> Observation {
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
            if pct <= SUSPICIOUS_PCT {
                continue;
            }
            let key = (p.pid(), p.name().to_owned());
            let run = self.procs.entry(key.clone()).or_insert_with(|| ProcRun {
                since: at,
                since_high: None,
                stats: Stats::default(),
                proc: p.clone(),
            });
            run.stats.add(pct);
            run.proc = p.clone();
            if pct > PROC_PCT {
                run.since_high.get_or_insert(at);
            } else {
                run.since_high = None;
            }
            seen.insert(key);
        }
        self.procs.retain(|k, _| seen.contains(k));

        let mut hot_procs: Vec<HotProc> = self
            .procs
            .values()
            .map(|r| HotProc {
                since: r.since,
                since_high: r.since_high,
                stats: r.stats,
                proc: r.proc.clone(),
                suspicious: suspicion(r.proc.name(), r.proc.exe()),
            })
            .collect();
        hot_procs.sort_by_key(|h| (h.since, h.proc.pid()));
        Observation {
            at,
            total_pct,
            user_away,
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
        user_away: bool,
    ) -> Observation {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(machine_id)
            .or_default()
            .observe(at, total_pct, top, user_away)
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
    level: String,
    pid: Option<i64>,
    proc_name: Option<String>,
    exe: Option<String>,
    started_at: i64,
    last_hot_at: i64,
}

/// Việc cần làm với DB sau một heartbeat (tính thuần, để test).
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    /// Cảnh báo đang mở vẫn còn cao: cộng mẫu này vào số liệu, và nâng mức
    /// nếu `raise` có.
    StillHot {
        id: i64,
        pct: f32,
        raise: Option<Level>,
    },
    /// Đóng cảnh báo.
    Close { id: i64 },
    /// Mở cảnh báo mới.
    Open(NewAlert),
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewAlert {
    pub kind: &'static str,
    pub level: Level,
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
        let level = Level::parse(&a.level);
        let hot_pct = match (a.kind.as_str(), a.pid, a.proc_name.as_deref()) {
            ("process", Some(pid), Some(name)) => {
                open_procs.insert((pid, name));
                u32::try_from(pid)
                    .ok()
                    .and_then(|pid| obs.proc_hot(pid, name))
                    // Cảnh báo đáng ngờ còn mở khi trên SUSPICIOUS_PCT, các
                    // cảnh báo khác khi trên PROC_PCT.
                    .filter(|h| level == Level::Suspicious || h.since_high.is_some())
                    .map(|h| h.proc.cpu_pct().get())
            }
            _ => {
                total_open = true;
                (obs.total_pct > TOTAL_PCT).then_some(obs.total_pct)
            }
        };
        if let Some(pct) = hot_pct {
            let now_level = if level == Level::Suspicious {
                Level::Suspicious
            } else {
                let name = a.proc_name.as_deref().unwrap_or_default();
                obs.level(a.started_at, dev_tool(name, a.exe.as_deref()))
            };
            out.push(Change::StillHot {
                id: a.id,
                pct,
                raise: (now_level > level).then_some(now_level),
            });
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
        let level = match h.suspicious {
            Some(_) => Level::Suspicious,
            None if ignore(&h.proc) => continue,
            // Đáng ngờ thì đếm từ `since`; còn lại phải trên PROC_PCT đủ lâu.
            None => match h.since_high {
                Some(s) => obs.level(s, dev_tool(h.proc.name(), h.proc.exe())),
                None => continue,
            },
        };
        out.push(Change::Open(NewAlert {
            kind: "process",
            level,
            proc: Some(h.proc.clone()),
            suspicious: h.suspicious,
            started_at: if h.suspicious.is_some() {
                h.since
            } else {
                h.since_high.unwrap_or(h.since)
            },
            stats: h.stats,
        }));
        opened_proc = true;
    }

    let any_proc_open = opened_proc || !open_procs.is_empty();
    if let Some((since, stats)) = obs.total_due()
        && !total_open
        && !any_proc_open
    {
        let top = obs.top.as_ref();
        let suspicious = top.and_then(|p| suspicion(p.name(), p.exe()));
        let skip = suspicious.is_none() && top.is_some_and(&ignore);
        if !skip {
            let level = match suspicious {
                Some(_) => Level::Suspicious,
                None => obs.level(since, top.is_some_and(|p| dev_tool(p.name(), p.exe()))),
            };
            out.push(Change::Open(NewAlert {
                kind: "total",
                level,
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
/// Trả `true` nếu có cảnh báo được mở, nâng mức hoặc đóng (trang web cần tải
/// lại).
pub async fn sync(pool: &SqlitePool, machine_id: i64, obs: &Observation) -> anyhow::Result<bool> {
    let open: Vec<OpenAlert> = sqlx::query_as!(
        OpenAlert,
        r#"SELECT id AS "id!", kind, level, pid, proc_name, exe, started_at, last_hot_at
           FROM cpu_alerts WHERE machine_id = ? AND ended_at IS NULL"#,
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
            Change::StillHot { id, pct, raise } => {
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
                if let Some(level) = raise {
                    let level = level.as_str();
                    sqlx::query!("UPDATE cpu_alerts SET level = ? WHERE id = ?", level, id)
                        .execute(&mut *tx)
                        .await?;
                    tracing::warn!(machine_id, alert_id = id, level, "CPU alert raised");
                    changed = true;
                }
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
                let level = a.level.as_str();
                let id = sqlx::query_scalar!(
                    r#"INSERT INTO cpu_alerts
                           (machine_id, kind, level, pid, proc_name, exe, proc_user, suspicious,
                            started_at, opened_at, last_hot_at, cpu_sum, samples, cpu_peak)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       RETURNING id AS "id!""#,
                    machine_id,
                    a.kind,
                    level,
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
                    level,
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
    fn feed(
        t: &mut Tracker,
        (from, to): (i64, i64),
        total: f32,
        top: &TopProcs,
        away: bool,
    ) -> Observation {
        let mut obs = Observation::default();
        for at in (from..=to).step_by(30) {
            obs = t.observe(at, total, Some(top), away);
        }
        obs
    }

    fn opened(changes: &[Change]) -> Vec<(&'static str, Level)> {
        changes
            .iter()
            .filter_map(|c| match c {
                Change::Open(a) => Some((a.kind, a.level)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn suspicious_processes() {
        assert_eq!(suspicion("bash", Some("/usr/bin/bash")), None);
        assert_eq!(suspicion("kworker/0:1", None), None);
        assert!(suspicion("x", Some("/home/a/bin/x (deleted)")).is_some());
        assert!(suspicion("x", Some("/tmp/x")).is_some());
        assert!(suspicion("x", Some("/dev/shm/x")).is_some());
        assert!(suspicion("x", Some("/home/a/.cache/.x/x")).is_some());
        assert!(suspicion("XMRig", Some("/opt/tools/XMRig")).is_some());
        assert!(suspicion("svc", Some("/usr/local/bin/kdevtmpfsi")).is_some());
        assert!(suspicion("kworker/0:1", Some("/usr/sbin/kworker")).is_some());
        assert!(suspicion("[kthreadd]", Some("/usr/bin/k")).is_some());
        // Không báo nhầm công cụ của lập trình viên.
        assert_eq!(
            suspicion(
                "rustc",
                Some("/home/hung/.rustup/toolchains/stable/bin/rustc")
            ),
            None
        );
        assert_eq!(
            suspicion("node", Some("/home/hung/.nvm/versions/node/v22/bin/node")),
            None
        );
        assert_eq!(
            suspicion("python3", Some("/home/hung/app/.venv/bin/python3")),
            None
        );
        assert_eq!(
            suspicion("main", Some("/tmp/go-build123/b001/exe/main")),
            None
        );
        assert_eq!(
            suspicion("java", Some("/usr/lib/jvm/bin/java (deleted)")),
            None
        );
        // …nhưng thư mục ẩn lồng trong thư mục công cụ vẫn đáng ngờ.
        assert!(suspicion("x", Some("/home/hung/.local/share/.x/x")).is_some());
    }

    #[test]
    fn dev_tools_need_a_standard_location() {
        assert!(dev_tool(
            "cc1plus",
            Some("/usr/lib/gcc/x86_64-linux-gnu/13/cc1plus")
        ));
        assert!(dev_tool(
            "node",
            Some("/home/hung/.nvm/versions/node/v22/bin/node")
        ));
        assert!(dev_tool("python3.12", Some("/usr/bin/python3.12")));
        assert!(dev_tool(
            "java",
            Some("/home/hung/.sdkman/candidates/java/21/bin/java")
        ));
        // Miner đổi tên thành node mà chạy từ chỗ lạ.
        assert!(!dev_tool("node", Some("/home/hung/Downloads/node")));
        assert!(!dev_tool("node", Some("/tmp/node")));
        assert!(!dev_tool("node", None));
        assert!(!dev_tool("blender", Some("/usr/bin/blender")));
    }

    #[test]
    fn busy_process_while_the_user_works_is_only_recorded() {
        let mut t = Tracker::default();
        let top = procs(vec![p(
            42,
            "myapp",
            Some("/home/hung/proj/target/debug/myapp"),
            75.0,
        )]);
        let obs = feed(&mut t, (0, 570), 80.0, &top, false);
        assert!(opened(&plan(&obs, &[], |_| false)).is_empty());
        let obs = t.observe(600, 80.0, Some(&top), false);
        assert_eq!(
            opened(&plan(&obs, &[], |_| false)),
            [("process", Level::Info)]
        );
        // Không ai dùng máy: cần chú ý.
        let mut t = Tracker::default();
        let obs = feed(&mut t, (0, 600), 80.0, &top, true);
        assert_eq!(
            opened(&plan(&obs, &[], |_| false)),
            [("process", Level::Warn)]
        );
        // Công cụ lập trình: chỉ ghi nhận, kể cả khi không ai dùng máy.
        let mut t = Tracker::default();
        let cc = procs(vec![p(7, "cc1plus", Some("/usr/lib/gcc/cc1plus"), 75.0)]);
        let obs = feed(&mut t, (0, 600), 80.0, &cc, true);
        assert_eq!(
            opened(&plan(&obs, &[], |_| false)),
            [("process", Level::Info)]
        );
    }

    fn open(
        id: i64,
        kind: &str,
        level: Level,
        proc: Option<(i64, &str, &str)>,
        started: i64,
        last: i64,
    ) -> OpenAlert {
        OpenAlert {
            id,
            kind: kind.into(),
            level: level.as_str().into(),
            pid: proc.map(|p| p.0),
            proc_name: proc.map(|p| p.1.into()),
            exe: proc.map(|p| p.2.into()),
            started_at: started,
            last_hot_at: last,
        }
    }

    #[test]
    fn info_alerts_are_raised_when_the_user_leaves_or_after_an_hour() {
        let exe = "/home/hung/proj/target/debug/myapp";
        let top = procs(vec![p(42, "myapp", Some(exe), 80.0)]);
        let a = open(5, "process", Level::Info, Some((42, "myapp", exe)), 0, 1170);
        // 20 phút, người dùng vẫn làm việc: giữ mức.
        let mut t = Tracker::default();
        let obs = feed(&mut t, (0, 1200), 85.0, &top, false);
        assert_eq!(
            plan(&obs, std::slice::from_ref(&a), |_| false),
            [Change::StillHot {
                id: 5,
                pct: 80.0,
                raise: None
            }]
        );
        // Người dùng rời máy.
        let obs = t.observe(1230, 85.0, Some(&top), true);
        assert_eq!(
            plan(&obs, std::slice::from_ref(&a), |_| false),
            [Change::StillHot {
                id: 5,
                pct: 80.0,
                raise: Some(Level::Warn)
            }]
        );
        // Hoặc đã kéo dài 60 phút dù người dùng vẫn làm việc.
        let mut t = Tracker::default();
        let obs = feed(&mut t, (0, 3600), 85.0, &top, false);
        assert_eq!(
            plan(&obs, std::slice::from_ref(&a), |_| false),
            [Change::StillHot {
                id: 5,
                pct: 80.0,
                raise: Some(Level::Warn)
            }]
        );
    }

    #[test]
    fn suspicious_processes_alert_sooner_and_ignore_the_allow_list() {
        let mut t = Tracker::default();
        let top = procs(vec![p(9, "node", Some("/tmp/.x/node"), 55.0)]);
        let obs = feed(&mut t, (0, 270), 60.0, &top, false);
        assert!(plan(&obs, &[], |_| true).is_empty());
        let obs = t.observe(300, 60.0, Some(&top), false);
        let changes = plan(&obs, &[], |_| true);
        match &changes[..] {
            [Change::Open(a)] => {
                assert_eq!((a.kind, a.level), ("process", Level::Suspicious));
                assert_eq!(a.suspicious, Some("chạy từ thư mục tạm"));
                assert_eq!(a.started_at, 0);
            }
            other => panic!("{other:?}"),
        }
        // 55% mà không đáng ngờ thì không bao giờ cảnh báo.
        let mut t = Tracker::default();
        let top = procs(vec![p(9, "node", Some("/usr/bin/node"), 55.0)]);
        let obs = feed(&mut t, (0, 7200), 60.0, &top, true);
        assert!(plan(&obs, &[], |_| false).is_empty());
    }

    #[test]
    fn exactly_seventy_or_a_dip_restarts_the_count() {
        let mut t = Tracker::default();
        let hot = procs(vec![p(42, "buggy", None, 71.0)]);
        let edge = procs(vec![p(42, "buggy", None, 70.0)]);
        feed(&mut t, (0, 300), 75.0, &hot, true);
        t.observe(330, 75.0, Some(&edge), true);
        let obs = feed(&mut t, (360, 930), 75.0, &hot, true);
        assert_eq!(obs.due_procs().count(), 0);
        let obs = t.observe(960, 75.0, Some(&hot), true);
        assert_eq!(obs.due_procs().count(), 1);
    }

    #[test]
    fn a_new_pid_or_a_heartbeat_gap_restarts_the_count() {
        let mut t = Tracker::default();
        feed(
            &mut t,
            (0, 540),
            75.0,
            &procs(vec![p(1, "a", None, 80.0)]),
            true,
        );
        let obs = t.observe(570, 75.0, Some(&procs(vec![p(2, "a", None, 80.0)])), true);
        assert_eq!(obs.hot_procs[0].since, 570);

        let mut t = Tracker::default();
        let top = procs(vec![p(1, "a", None, 80.0)]);
        feed(&mut t, (0, 300), 75.0, &top, true);
        // Mất 2 phút heartbeat.
        let obs = feed(&mut t, (420, 960), 75.0, &top, true);
        assert_eq!(obs.watching_since, 420);
        assert_eq!(obs.due_procs().count(), 0);
    }

    #[test]
    fn total_alert_after_fifteen_minutes_names_the_top_process() {
        let mut t = Tracker::default();
        // Nhiều tiến trình cùng ngốn, không cái nào trên 70%.
        let top = procs(vec![
            p(10, "stress", Some("/usr/bin/stress"), 40.0),
            p(11, "stress", Some("/usr/bin/stress"), 35.0),
        ]);
        let obs = feed(&mut t, (0, 870), 95.0, &top, true);
        assert!(obs.total_due().is_none());
        let obs = t.observe(900, 95.0, Some(&top), true);
        let changes = plan(&obs, &[], |_| false);
        match &changes[..] {
            [Change::Open(a)] => {
                assert_eq!((a.kind, a.level), ("total", Level::Warn));
                assert_eq!(a.proc.as_ref().unwrap().pid(), 10);
                assert_eq!(a.stats.samples, 31);
            }
            other => panic!("{other:?}"),
        }
        // Build với make đang chạy lúc người dùng làm việc: chỉ ghi nhận.
        let mut t = Tracker::default();
        let make = procs(vec![p(10, "make", Some("/usr/bin/make"), 40.0)]);
        let obs = feed(&mut t, (0, 900), 95.0, &make, true);
        assert_eq!(
            opened(&plan(&obs, &[], |_| false)),
            [("total", Level::Info)]
        );
        // Agent cũ (không có top_procs) vẫn có cảnh báo total.
        let mut t = Tracker::default();
        let mut obs = Observation::default();
        for at in (0..=900).step_by(30) {
            obs = t.observe(at, 99.0, None, true);
        }
        let changes = plan(&obs, &[], |_| false);
        assert!(matches!(
            &changes[..],
            [Change::Open(NewAlert {
                kind: "total",
                proc: None,
                level: Level::Warn,
                ..
            })]
        ));
    }

    #[test]
    fn ignore_list() {
        let mut t = Tracker::default();
        let top = procs(vec![p(1, "blender", Some("/usr/bin/blender"), 95.0)]);
        let obs = feed(&mut t, (0, 1200), 99.0, &top, true);
        assert!(plan(&obs, &[], |p| p.name() == "blender").is_empty());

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

    #[test]
    fn open_alerts_close_after_five_quiet_minutes() {
        let mut t = Tracker::default();
        let top = procs(vec![p(42, "buggy", None, 80.0)]);
        feed(&mut t, (0, 1200), 85.0, &top, true);
        let a = open(7, "process", Level::Warn, Some((42, "buggy", "")), 0, 1200);
        let quiet = procs(vec![]);
        let obs = feed(&mut t, (1230, 1470), 10.0, &quiet, true);
        assert!(plan(&obs, std::slice::from_ref(&a), |_| false).is_empty());
        let obs = t.observe(1500, 10.0, Some(&quiet), true);
        assert_eq!(plan(&obs, &[a], |_| false), [Change::Close { id: 7 }]);
        // Cảnh báo không đáng ngờ xuống 60% (dưới 70%) cũng tính là hết cao.
        let mut t = Tracker::default();
        let mid = procs(vec![p(42, "buggy", None, 60.0)]);
        let obs = feed(&mut t, (0, 300), 65.0, &mid, true);
        let a = open(8, "process", Level::Warn, Some((42, "buggy", "")), 0, 0);
        assert_eq!(plan(&obs, &[a], |_| false), [Change::Close { id: 8 }]);
    }

    #[test]
    fn after_reconnect_quiet_time_counts_from_the_new_session() {
        // Cảnh báo mở trước khi server khởi động lại; last_hot_at đã cũ.
        let mut t = Tracker::default();
        let obs = t.observe(100_000, 5.0, Some(&procs(vec![])), false);
        let a = open(3, "total", Level::Warn, None, 0, 1_000);
        assert!(plan(&obs, std::slice::from_ref(&a), |_| false).is_empty());
        let obs = feed(&mut t, (100_030, 100_300), 5.0, &procs(vec![]), false);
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
