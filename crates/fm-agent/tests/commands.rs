#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Cổng lệnh của agent: không chạy lặp theo `cmd_id`, bỏ lệnh quá hạn.

use std::path::PathBuf;

use fm_agent::commands::{CommandGate, Decision, DoneLog, Entry};
use fm_proto::{Action, Command, ResultStatus, Uuid};

const NOW: i64 = 1_765_790_000;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let n: u64 = rand_suffix();
        let dir = std::env::temp_dir().join(format!("fm-agent-{tag}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn log(&self) -> PathBuf {
        self.0.join("done.log")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rand_suffix() -> u64 {
    let mut b = [0u8; 8];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b).unwrap();
    u64::from_le_bytes(b)
}

fn cmd(n: u128, expires_at: i64) -> Command {
    Command {
        cmd_id: Uuid::from_u128(n),
        expires_at,
        action: Action::Refresh,
    }
}

fn gate(dir: &TempDir) -> CommandGate {
    CommandGate::new(DoneLog::open(&dir.log()).unwrap())
}

fn reply_status(d: Decision) -> ResultStatus {
    match d {
        Decision::Reply(r) => r.status,
        other => panic!("expected a reply, got {other:?}"),
    }
}

#[test]
fn resent_command_is_not_run_twice() {
    let dir = TempDir::new("dup");
    let mut g = gate(&dir);
    let c = cmd(1, NOW + 60);

    assert_eq!(g.accept(c.clone(), NOW), Decision::Run(c.clone()));
    // Server gửi lại trong lúc lệnh đang chạy: bỏ qua.
    assert_eq!(g.accept(c.clone(), NOW), Decision::Ignore);
    let r = g.finish(c.cmd_id, ResultStatus::Done, Some(0), "ok".into());
    assert_eq!(r.status, ResultStatus::Done);

    // Gửi lại sau khi đã xong (kết quả có thể đã mất cùng kết nối cũ): không
    // chạy, trả lại trạng thái đã có.
    assert_eq!(reply_status(g.accept(c.clone(), NOW)), ResultStatus::Done);
}

#[test]
fn done_log_survives_an_agent_restart() {
    let dir = TempDir::new("restart");
    let done = cmd(1, NOW + 60);
    let interrupted = cmd(2, NOW + 60);
    {
        let mut g = gate(&dir);
        assert!(matches!(g.accept(done.clone(), NOW), Decision::Run(_)));
        g.finish(
            done.cmd_id,
            ResultStatus::Failed,
            Some(100),
            "apt failed".into(),
        );
        // Lệnh thứ hai bắt đầu rồi agent bị tắt giữa chừng.
        assert!(matches!(
            g.accept(interrupted.clone(), NOW),
            Decision::Run(_)
        ));
    }

    let mut g = gate(&dir);
    assert_eq!(reply_status(g.accept(done, NOW)), ResultStatus::Failed);
    // Không chạy lại lệnh bị ngắt (ví dụ reboot đang dở); báo failed.
    assert_eq!(
        reply_status(g.accept(interrupted.clone(), NOW)),
        ResultStatus::Failed
    );
    let log = DoneLog::open(&dir.log()).unwrap();
    assert_eq!(
        log.get(interrupted.cmd_id),
        Some(Entry::Finished(ResultStatus::Failed))
    );
}

#[test]
fn expired_command_is_skipped_and_remembered() {
    let dir = TempDir::new("expired");
    let mut g = gate(&dir);
    let c = cmd(1, NOW);
    assert_eq!(
        reply_status(g.accept(c.clone(), NOW)),
        ResultStatus::Expired
    );
    // Đồng hồ máy lùi lại cũng không làm lệnh đã bỏ chạy được nữa.
    assert_eq!(reply_status(g.accept(c, NOW - 3600)), ResultStatus::Expired);

    let fresh = cmd(2, NOW + 1);
    assert!(matches!(g.accept(fresh, NOW), Decision::Run(_)));
}

#[test]
fn broken_lines_are_ignored() {
    let dir = TempDir::new("broken");
    let id = Uuid::from_u128(7);
    // Dòng cuối bị cắt khi mất điện.
    std::fs::write(
        dir.log(),
        format!("{id} start\n{id} done\nnot-a-uuid done\n{id} do"),
    )
    .unwrap();
    let log = DoneLog::open(&dir.log()).unwrap();
    assert_eq!(log.get(id), Some(Entry::Finished(ResultStatus::Done)));
}

#[test]
fn long_log_is_compacted_without_losing_recent_ids() {
    let dir = TempDir::new("compact");
    let mut text = String::new();
    for n in 0..6000u128 {
        let id = Uuid::from_u128(n);
        text.push_str(&format!("{id} start\n{id} done\n"));
    }
    std::fs::write(dir.log(), text).unwrap();

    let mut log = DoneLog::open(&dir.log()).unwrap();
    let lines = std::fs::read_to_string(dir.log()).unwrap().lines().count();
    assert_eq!(lines, 5000, "one line per kept id");
    assert_eq!(log.get(Uuid::from_u128(0)), None, "oldest ids dropped");
    assert_eq!(
        log.get(Uuid::from_u128(5999)),
        Some(Entry::Finished(ResultStatus::Done))
    );
    // Vẫn ghi tiếp được sau khi gọn.
    log.record(Uuid::from_u128(9999), Entry::Started).unwrap();
    let reopened = DoneLog::open(&dir.log()).unwrap();
    assert_eq!(reopened.get(Uuid::from_u128(9999)), Some(Entry::Started));
}
