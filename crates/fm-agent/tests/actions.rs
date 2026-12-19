#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Các action update/reboot/shutdown chạy trên hệ thống giả, thời gian giả.
//! Không lệnh thật nào được chạy.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fm_agent::actions::{self, Power};
use fm_agent::commands::{CommandGate, DoneLog};
use fm_agent::executor::{Executor, Outbox};
use fm_agent::inventory::{InventoryHandle, spawn_collector};
use fm_agent::system::{DesktopUser, Output, Prog, Run, RunError, System};
use fm_proto::{
    Action, AgentMessage, Command, DelayMin, Inventory, LogText, NotifyMessage, PowerParams,
    ResultStatus, UpdateMode, UpdateParams, Uuid,
};
use tokio::time::Instant;

type Reply = Result<Output, RunError>;

#[derive(Default)]
struct FakeSystem {
    runs: Mutex<Vec<Run>>,
    replies: Mutex<HashMap<&'static str, VecDeque<Reply>>>,
    /// Số lần kiểm tra khóa còn thấy bị giữ.
    locked_checks: AtomicU32,
    interrupted: bool,
    users: Vec<DesktopUser>,
}

impl FakeSystem {
    fn reply(&self, prog: Prog, reply: Reply) {
        self.replies
            .lock()
            .unwrap()
            .entry(prog.path())
            .or_default()
            .push_back(reply);
    }

    fn runs(&self) -> Vec<Run> {
        self.runs.lock().unwrap().clone()
    }

    fn lines(&self) -> Vec<String> {
        self.runs().iter().map(ToString::to_string).collect()
    }
}

fn ok(text: &str) -> Reply {
    Ok(Output {
        code: Some(0),
        text: text.into(),
    })
}

fn exit(code: i32, text: &str) -> Reply {
    Ok(Output {
        code: Some(code),
        text: text.into(),
    })
}

impl System for FakeSystem {
    async fn run(&self, run: &Run) -> Result<Output, RunError> {
        self.runs.lock().unwrap().push(run.clone());
        let next = self
            .replies
            .lock()
            .unwrap()
            .get_mut(run.prog.path())
            .and_then(VecDeque::pop_front);
        next.unwrap_or_else(|| ok(""))
    }
    fn dpkg_locked(&self) -> bool {
        // Vòng compare_exchange thay cho fetch_update (bị deprecate từ Rust 1.100,
        // còn try_update chưa có ở các bản cũ hơn).
        let mut n = self.locked_checks.load(Ordering::SeqCst);
        while n > 0 {
            match self
                .locked_checks
                .compare_exchange(n, n - 1, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return true,
                Err(current) => n = current,
            }
        }
        false
    }
    fn dpkg_interrupted(&self) -> bool {
        self.interrupted
    }
    fn desktop_users(&self) -> Vec<DesktopUser> {
        self.users.clone()
    }
}

const APT_UPDATE: &str = "/usr/bin/apt-get -q -o DPkg::Lock::Timeout=120 update";
const DIST_UPGRADE: &str = "/usr/bin/apt-get -y -q -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confold dist-upgrade";

fn env(run: &Run, key: &str) -> Option<String> {
    run.env
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.clone())
}

#[tokio::test(start_paused = true)]
async fn update_all_runs_apt_dist_upgrade_and_snap_refresh() {
    let sys = Arc::new(FakeSystem::default());
    sys.reply(
        Prog::AptGet,
        ok("Hit:1 http://archive.ubuntu.com noble InRelease\n"),
    );
    sys.reply(Prog::AptGet, ok("0 upgraded, 0 newly installed\n"));
    let out = actions::update(&sys, UpdateMode::All, false).await;

    assert_eq!(out.status, ResultStatus::Done);
    assert_eq!(out.exit_code, Some(0));
    assert_eq!(
        sys.lines(),
        [APT_UPDATE, DIST_UPGRADE, "/usr/bin/snap refresh"]
    );
    let runs = sys.runs();
    for r in &runs[..2] {
        assert_eq!(env(r, "DEBIAN_FRONTEND").as_deref(), Some("noninteractive"));
    }
    assert!(out.log.contains(&format!("$ {APT_UPDATE}\nHit:1")));
    assert!(out.log.contains("0 upgraded"));
}

#[tokio::test(start_paused = true)]
async fn update_security_uses_unattended_upgrade_only() {
    let sys = Arc::new(FakeSystem::default());
    let out = actions::update(&sys, UpdateMode::Security, false).await;
    assert_eq!(out.status, ResultStatus::Done);
    assert_eq!(sys.lines(), [APT_UPDATE, "/usr/bin/unattended-upgrade -v"]);
    assert_eq!(
        env(&sys.runs()[1], "DEBIAN_FRONTEND").as_deref(),
        Some("noninteractive")
    );
}

#[tokio::test(start_paused = true)]
async fn low_priority_update_runs_every_step_under_nice_and_ionice() {
    let sys = Arc::new(FakeSystem {
        interrupted: true,
        ..FakeSystem::default()
    });
    let out = actions::update(&sys, UpdateMode::Security, true).await;
    assert_eq!(out.status, ResultStatus::Done);
    let runs = sys.runs();
    assert_eq!(runs.len(), 3);
    assert!(runs.iter().all(|r| r.low_priority));
    assert!(
        sys.lines()[2]
            .starts_with("/usr/bin/nice -n 19 /usr/bin/ionice -c 3 -- /usr/bin/unattended-upgrade")
    );
    assert!(out.log.contains("low CPU and disk priority"));
}

#[tokio::test(start_paused = true)]
async fn interrupted_dpkg_is_repaired_first() {
    let sys = Arc::new(FakeSystem {
        interrupted: true,
        ..FakeSystem::default()
    });
    let out = actions::update(&sys, UpdateMode::Security, false).await;
    assert_eq!(out.status, ResultStatus::Done);
    assert_eq!(
        sys.lines()[0],
        "/usr/bin/dpkg --force-confold --configure -a"
    );
    assert_eq!(sys.lines()[1], APT_UPDATE);
}

#[tokio::test(start_paused = true)]
async fn waits_for_the_dpkg_lock() {
    let sys = Arc::new(FakeSystem::default());
    // Bị giữ ở lần kiểm tra đầu và 2 lần thăm dò sau (mỗi 5 giây).
    sys.locked_checks.store(3, Ordering::SeqCst);
    let start = Instant::now();
    let out = actions::update(&sys, UpdateMode::Security, false).await;
    assert_eq!(start.elapsed(), Duration::from_secs(15));
    assert_eq!(out.status, ResultStatus::Done);
    assert!(out.log.contains("dpkg is locked"));
    assert_eq!(sys.lines()[0], APT_UPDATE);
}

#[tokio::test(start_paused = true)]
async fn gives_up_after_ten_minutes_of_dpkg_lock() {
    let sys = Arc::new(FakeSystem::default());
    sys.locked_checks.store(u32::MAX, Ordering::SeqCst);
    let start = Instant::now();
    let out = actions::update(&sys, UpdateMode::All, false).await;
    assert_eq!(start.elapsed(), Duration::from_secs(600));
    assert_eq!(out.status, ResultStatus::Failed);
    assert!(sys.runs().is_empty(), "nothing runs while dpkg is locked");
}

#[tokio::test(start_paused = true)]
async fn failed_apt_update_stops_the_update() {
    let sys = Arc::new(FakeSystem::default());
    sys.reply(Prog::AptGet, exit(100, "E: Could not resolve host\n"));
    let out = actions::update(&sys, UpdateMode::All, false).await;
    assert_eq!(out.status, ResultStatus::Failed);
    assert_eq!(out.exit_code, Some(100));
    assert_eq!(sys.lines(), [APT_UPDATE]);
    assert!(out.log.contains("Could not resolve host\nexit code 100"));
}

#[tokio::test(start_paused = true)]
async fn snap_refresh_runs_even_if_apt_fails_and_is_skipped_without_snapd() {
    let sys = Arc::new(FakeSystem::default());
    sys.reply(Prog::AptGet, ok(""));
    sys.reply(Prog::AptGet, exit(1, "dpkg error"));
    sys.reply(Prog::Snap, Err(RunError::NotFound("/usr/bin/snap")));
    let out = actions::update(&sys, UpdateMode::All, false).await;
    assert_eq!(out.status, ResultStatus::Failed);
    assert_eq!(out.exit_code, Some(1), "first failing step");
    assert_eq!(sys.runs().len(), 3);
    assert!(out.log.contains("/usr/bin/snap is not installed; skipped"));
}

fn power(delay: u8, message: &str) -> PowerParams {
    PowerParams {
        delay_min: DelayMin::new(delay).unwrap(),
        message: NotifyMessage::new(message.into()).unwrap(),
    }
}

fn desktop() -> Vec<DesktopUser> {
    vec![
        DesktopUser {
            name: "hung".into(),
            uid: 1000,
        },
        DesktopUser {
            name: "an".into(),
            uid: 1001,
        },
    ]
}

#[tokio::test(start_paused = true)]
async fn power_notifies_every_desktop_user_then_waits() {
    let sys = Arc::new(FakeSystem {
        users: desktop(),
        ..FakeSystem::default()
    });
    let start = Instant::now();
    let out = actions::announce_and_wait(&sys, Power::Reboot, &power(5, "-v Lưu bài")).await;
    assert_eq!(start.elapsed(), Duration::from_secs(5 * 60));
    assert_eq!(out.status, ResultStatus::Done);

    let runs = sys.runs();
    assert_eq!(runs.len(), 2, "no systemctl yet");
    assert_eq!(runs[0].prog, Prog::Runuser);
    assert_eq!(
        runs[0].args,
        [
            "-u",
            "hung",
            "--",
            "notify-send",
            "--urgency=critical",
            "--app-name=Fleet manager",
            "--",
            "Máy sẽ khởi động lại sau 5 phút",
            // Lời nhắn bắt đầu bằng "-" vẫn là văn bản, không phải tùy chọn.
            "-v Lưu bài",
        ]
    );
    assert_eq!(
        env(&runs[1], "DBUS_SESSION_BUS_ADDRESS").as_deref(),
        Some("unix:path=/run/user/1001/bus")
    );
}

#[tokio::test(start_paused = true)]
async fn failed_notification_does_not_stop_shutdown() {
    let sys = Arc::new(FakeSystem {
        users: desktop(),
        ..FakeSystem::default()
    });
    sys.reply(Prog::Runuser, Err(RunError::NotFound("/usr/sbin/runuser")));
    let out = actions::announce_and_wait(&sys, Power::Shutdown, &power(0, "")).await;
    assert_eq!(out.status, ResultStatus::Done);
    assert_eq!(sys.runs()[1].args[7], "Máy sẽ tắt ngay bây giờ");
    assert_eq!(sys.runs()[1].args[8], "Hãy lưu công việc đang làm.");
}

// --- Executor ---------------------------------------------------------------

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut b = [0u8; 8];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "fm-agent-{tag}-{}-{}",
            std::process::id(),
            u64::from_le_bytes(b)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct NoInventory;

impl fm_agent::inventory::Collect for NoInventory {
    async fn collect(&self) -> anyhow::Result<Inventory> {
        anyhow::bail!("not used")
    }
}

fn executor(sys: &Arc<FakeSystem>, dir: &TempDir) -> (Executor<Arc<FakeSystem>>, Outbox) {
    let gate = CommandGate::new(DoneLog::open(&dir.0.join("done.log")).unwrap());
    let (inventory, _task): (InventoryHandle, _) = spawn_collector(NoInventory);
    Executor::new(gate, sys.clone(), inventory)
}

fn command(n: u128, action: Action) -> Command {
    Command {
        cmd_id: Uuid::from_u128(n),
        expires_at: i64::MAX,
        action,
    }
}

async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn reboot_sends_the_result_before_calling_systemctl() {
    let dir = TempDir::new("exec-reboot");
    let sys = Arc::new(FakeSystem::default());
    let (exec, mut outbox) = executor(&sys, &dir);
    exec.handle(command(1, Action::Reboot(power(0, ""))));

    let ack = outbox.recv().await.unwrap();
    assert!(matches!(ack.msg, AgentMessage::CmdAck(_)));
    let result = outbox.recv().await.unwrap();
    let AgentMessage::CmdResult(r) = &result.msg else {
        panic!("expected result")
    };
    assert_eq!(r.status, ResultStatus::Done);
    settle().await;
    assert!(
        sys.runs().iter().all(|r| r.prog != Prog::Systemctl),
        "systemctl waits until the result is on the wire"
    );

    result.sent.unwrap().send(()).unwrap();
    settle().await;
    assert_eq!(sys.lines().last().unwrap(), "/usr/bin/systemctl reboot");

    // Server gửi lại sau khi máy khởi động: không reboot lần hai.
    exec.handle(command(1, Action::Reboot(power(0, ""))));
    let again = outbox.recv().await.unwrap();
    assert!(matches!(&again.msg, AgentMessage::CmdResult(r) if r.status == ResultStatus::Done));
    settle().await;
    let reboots = sys
        .runs()
        .iter()
        .filter(|r| r.prog == Prog::Systemctl)
        .count();
    assert_eq!(reboots, 1);
}

#[tokio::test(start_paused = true)]
async fn shutdown_goes_ahead_if_the_result_cannot_be_delivered() {
    let dir = TempDir::new("exec-offline");
    let sys = Arc::new(FakeSystem::default());
    let (exec, mut outbox) = executor(&sys, &dir);
    exec.handle(command(2, Action::Shutdown(power(1, ""))));
    let start = Instant::now();
    outbox.recv().await.unwrap(); // ack
    let result = outbox.recv().await.unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(60), "delay_min = 1");
    // Mất mạng: không ai xác nhận đã gửi. Vẫn tắt máy sau 10 giây.
    let _keep = result.sent;
    tokio::time::sleep(Duration::from_secs(10)).await;
    settle().await;
    assert_eq!(sys.lines().last().unwrap(), "/usr/bin/systemctl poweroff");
}

#[tokio::test(start_paused = true)]
async fn update_runs_in_the_background_and_log_is_capped() {
    let dir = TempDir::new("exec-update");
    let sys = Arc::new(FakeSystem::default());
    sys.reply(Prog::AptGet, ok(""));
    let big = format!("{}THE END\n", "x".repeat(200 * 1024));
    sys.reply(Prog::AptGet, ok(&big));
    let (exec, mut outbox) = executor(&sys, &dir);
    exec.handle(command(
        3,
        Action::Update(UpdateParams {
            mode: UpdateMode::All,
            low_priority: false,
        }),
    ));
    // handle trả về ngay; ack đã nằm trong hộp thư.
    let ack = outbox.try_recv().unwrap();
    assert!(matches!(ack.msg, AgentMessage::CmdAck(_)));

    let result = outbox.recv().await.unwrap();
    let AgentMessage::CmdResult(r) = result.msg else {
        panic!("expected result")
    };
    assert_eq!(r.status, ResultStatus::Done);
    assert_eq!(r.exit_code, Some(0));
    assert!(r.log.as_str().len() <= 64 * 1024);
    assert!(r.log.as_str().contains("THE END"), "keeps the tail");
    assert!(LogText::new(r.log.as_str().to_owned()).is_ok());
}
