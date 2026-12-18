//! Các bước của `update`, `reboot` và `shutdown`, chạy qua [`System`] nên test
//! được bằng bản giả với thời gian giả.

use std::fmt::Write as _;
use std::time::Duration;

use fm_proto::{PowerParams, ResultStatus, UpdateMode};
use tokio::time::{Instant, sleep};

use crate::system::{Output, Prog, Run, RunError, System};

/// Chờ khóa dpkg tối đa 10 phút.
pub const DPKG_LOCK_WAIT: Duration = Duration::from_secs(10 * 60);
const DPKG_LOCK_POLL: Duration = Duration::from_secs(5);
/// apt-get tự chờ thêm nếu khóa bị giành mất ngay sau khi ta kiểm tra.
const APT_LOCK_TIMEOUT: &str = "DPkg::Lock::Timeout=120";

const T_CONFIGURE: Duration = Duration::from_secs(30 * 60);
const T_APT_UPDATE: Duration = Duration::from_secs(10 * 60);
const T_UPGRADE: Duration = Duration::from_secs(2 * 60 * 60);
const T_SNAP: Duration = Duration::from_secs(30 * 60);
const T_NOTIFY: Duration = Duration::from_secs(15);
const T_SYSTEMCTL: Duration = Duration::from_secs(60);

/// Kết quả một action: trạng thái, mã thoát (của bước lỗi, hoặc 0), log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub status: ResultStatus,
    pub exit_code: Option<i32>,
    pub log: String,
}

/// Ghi log từng bước và nhớ bước lỗi đầu tiên.
#[derive(Debug, Default)]
struct Steps {
    log: String,
    failed: Option<Option<i32>>,
    /// Mọi bước chạy ưu tiên thấp.
    low_priority: bool,
}

impl Steps {
    fn note(&mut self, msg: &str) {
        self.log.push_str(msg);
        self.log.push('\n');
    }

    /// Chạy một bước; trả `true` nếu thành công.
    async fn run<S: System>(&mut self, system: &S, run: Run) -> bool {
        self.run_inner(system, run, false).await
    }

    /// Như [`Self::run`], nhưng chương trình chưa cài thì bỏ qua (ví dụ snap).
    async fn run_unless_missing<S: System>(&mut self, system: &S, run: Run) -> bool {
        self.run_inner(system, run, true).await
    }

    async fn run_inner<S: System>(&mut self, system: &S, run: Run, optional: bool) -> bool {
        let run = if self.low_priority {
            run.low_priority(true)
        } else {
            run
        };
        let _ = writeln!(self.log, "$ {run}");
        match system.run(&run).await {
            Err(RunError::NotFound(prog)) if optional => {
                let _ = writeln!(self.log, "{prog} is not installed; skipped");
                true
            }
            Ok(Output { code, text }) => {
                self.log.push_str(&text);
                if !text.is_empty() && !text.ends_with('\n') {
                    self.log.push('\n');
                }
                if code == Some(0) {
                    true
                } else {
                    let _ = match code {
                        Some(c) => writeln!(self.log, "exit code {c}"),
                        None => writeln!(self.log, "killed"),
                    };
                    self.failed.get_or_insert(code);
                    false
                }
            }
            Err(err) => {
                let _ = writeln!(self.log, "error: {err}");
                self.failed.get_or_insert(None);
                false
            }
        }
    }

    fn outcome(self) -> Outcome {
        match self.failed {
            None => Outcome {
                status: ResultStatus::Done,
                exit_code: Some(0),
                log: self.log,
            },
            Some(code) => Outcome {
                status: ResultStatus::Failed,
                exit_code: code,
                log: self.log,
            },
        }
    }
}

fn apt_env(run: Run) -> Run {
    run.env("DEBIAN_FRONTEND", "noninteractive")
        .env("APT_LISTCHANGES_FRONTEND", "none")
}

/// Chờ tới khi không ai giữ khóa dpkg; `false` nếu quá [`DPKG_LOCK_WAIT`].
async fn wait_dpkg_lock<S: System>(system: &S, steps: &mut Steps) -> bool {
    let start = Instant::now();
    if !system.dpkg_locked() {
        return true;
    }
    steps.note("dpkg is locked (apt or unattended-upgrades is running); waiting up to 10 minutes");
    while start.elapsed() < DPKG_LOCK_WAIT {
        sleep(DPKG_LOCK_POLL).await;
        if !system.dpkg_locked() {
            let _ = writeln!(
                steps.log,
                "dpkg lock released after {} s",
                start.elapsed().as_secs()
            );
            return true;
        }
    }
    false
}

/// `update`: chờ khóa dpkg, sửa lần cài bị ngắt, `apt-get update`, rồi
/// `dist-upgrade` (mode `all`, kèm `snap refresh`) hoặc `unattended-upgrade`
/// (mode `security`, chỉ bản vá bảo mật). `low_priority`: mọi bước chạy với
/// CPU và đĩa ưu tiên thấp nhất. Thu lại inventory do bên gọi làm.
pub async fn update<S: System>(system: &S, mode: UpdateMode, low_priority: bool) -> Outcome {
    let mut steps = Steps {
        low_priority,
        ..Steps::default()
    };
    if low_priority {
        steps.note("running with low CPU and disk priority");
    }
    if !wait_dpkg_lock(system, &mut steps).await {
        steps.note("dpkg is still locked after 10 minutes; giving up");
        steps.failed = Some(None);
        return steps.outcome();
    }

    if system.dpkg_interrupted() {
        steps.note("a previous dpkg run was interrupted; running dpkg --configure -a");
        let run = Run::new(
            Prog::Dpkg,
            &["--force-confold", "--configure", "-a"],
            T_CONFIGURE,
        );
        if !steps.run(system, apt_env(run)).await {
            return steps.outcome();
        }
    }

    let run = Run::new(
        Prog::AptGet,
        &["-q", "-o", APT_LOCK_TIMEOUT, "update"],
        T_APT_UPDATE,
    );
    if !steps.run(system, apt_env(run)).await {
        return steps.outcome();
    }

    match mode {
        UpdateMode::All => {
            let run = Run::new(
                Prog::AptGet,
                &[
                    "-y",
                    "-q",
                    "-o",
                    APT_LOCK_TIMEOUT,
                    "-o",
                    "Dpkg::Options::=--force-confold",
                    "dist-upgrade",
                ],
                T_UPGRADE,
            );
            steps.run(system, apt_env(run)).await;
            // snap vẫn được làm mới dù apt lỗi: hai nguồn độc lập.
            let run = Run::new(Prog::Snap, &["refresh"], T_SNAP);
            steps.run_unless_missing(system, run).await;
        }
        UpdateMode::Security => {
            let run = Run::new(Prog::UnattendedUpgrade, &["-v"], T_UPGRADE);
            steps.run(system, apt_env(run)).await;
        }
    }
    steps.outcome()
}

/// Reboot hay shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Power {
    Reboot,
    Shutdown,
}

impl Power {
    fn systemctl_verb(self) -> &'static str {
        match self {
            Self::Reboot => "reboot",
            Self::Shutdown => "poweroff",
        }
    }
}

/// Tiêu đề thông báo cho người đang dùng máy.
pub fn notice_title(power: Power, delay_min: u8) -> String {
    let what = match power {
        Power::Reboot => "khởi động lại",
        Power::Shutdown => "tắt",
    };
    if delay_min == 0 {
        format!("Máy sẽ {what} ngay bây giờ")
    } else {
        format!("Máy sẽ {what} sau {delay_min} phút")
    }
}

/// Phần đầu của reboot/shutdown: báo cho người đang đăng nhập rồi chờ
/// `delay_min`. Bên gọi gửi `cmd_result` rồi mới gọi [`power_off`].
pub async fn announce_and_wait<S: System>(
    system: &S,
    power: Power,
    params: &PowerParams,
) -> Outcome {
    let mut steps = Steps::default();
    let delay = params.delay_min.get();
    let title = notice_title(power, delay);
    let body = if params.message.as_str().is_empty() {
        "Hãy lưu công việc đang làm.".to_owned()
    } else {
        params.message.as_str().to_owned()
    };
    let users = system.desktop_users();
    if users.is_empty() {
        steps.note("nobody has a desktop session; no notification sent");
    }
    for user in users {
        let run = Run::new(
            Prog::Runuser,
            &[
                "-u",
                &user.name,
                "--",
                "notify-send",
                "--urgency=critical",
                "--app-name=Fleet manager",
                "--",
                &title,
                &body,
            ],
            T_NOTIFY,
        )
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path=/run/user/{}/bus", user.uid),
        )
        .env("XDG_RUNTIME_DIR", format!("/run/user/{}", user.uid));
        // Thông báo lỗi không chặn lệnh.
        let mut note = Steps::default();
        note.run(system, run).await;
        steps.log.push_str(&note.log);
    }
    if delay > 0 {
        let _ = writeln!(steps.log, "waiting {delay} min");
        sleep(Duration::from_secs(u64::from(delay) * 60)).await;
    }
    let _ = writeln!(steps.log, "calling systemctl {}", power.systemctl_verb());
    Outcome {
        status: ResultStatus::Done,
        exit_code: None,
        log: steps.log,
    }
}

/// `systemctl reboot` / `systemctl poweroff`. Kết quả đã gửi trước đó, nên lỗi
/// ở đây chỉ ghi log.
pub async fn power_off<S: System>(system: &S, power: Power) {
    let run = Run::new(Prog::Systemctl, &[power.systemctl_verb()], T_SYSTEMCTL);
    match system.run(&run).await {
        Ok(out) if out.success() => {
            tracing::info!(verb = power.systemctl_verb(), "systemctl called")
        }
        Ok(out) => tracing::error!(
            verb = power.systemctl_verb(),
            code = ?out.code,
            output = out.text.trim(),
            "systemctl failed"
        ),
        Err(err) => {
            tracing::error!(verb = power.systemctl_verb(), error = %err, "systemctl failed")
        }
    }
}
