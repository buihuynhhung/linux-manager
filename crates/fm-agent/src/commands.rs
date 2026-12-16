//! Nhận lệnh từ server: bỏ lệnh quá hạn và không bao giờ chạy một `cmd_id`
//! hai lần, kể cả khi server gửi lại sau khi mất kết nối hay agent khởi động lại.
//!
//! `done.log` (mặc định `/var/lib/fm-agent/done.log`) có mỗi dòng
//! `<cmd_id> <trạng thái>`: `start` được ghi (và `fsync`) **trước** khi chạy,
//! rồi `done` / `failed` / `expired` khi có kết quả. Nhờ vậy:
//!
//! - lệnh đã có kết quả mà server gửi lại: không chạy, trả lại trạng thái cũ
//!   (server có thể đã mất `cmd_result` cùng kết nối cũ);
//! - lệnh có `start` mà agent không còn đang chạy (agent bị tắt giữa chừng,
//!   máy mất điện): không chạy lại, báo `failed`;
//! - lệnh đang chạy mà server gửi lại: bỏ qua, kết quả sẽ tới sau.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use fm_proto::{CmdResult, Command, LogText, ResultStatus, Uuid};

pub const DONE_LOG: &str = "/var/lib/fm-agent/done.log";
/// Số `cmd_id` giữ lại khi gọn file. Lệnh hết hạn sau tối đa 24 giờ, nên chỉ
/// cần nhớ vài trăm lệnh gần nhất; 5000 là dư.
const KEEP_IDS: usize = 5000;

/// Trạng thái của một `cmd_id` trong `done.log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    /// Đã bắt đầu, chưa có kết quả.
    Started,
    Finished(ResultStatus),
}

fn status_word(s: ResultStatus) -> &'static str {
    match s {
        ResultStatus::Done => "done",
        ResultStatus::Failed => "failed",
        ResultStatus::Expired => "expired",
    }
}

fn parse_line(line: &str) -> Option<(Uuid, Entry)> {
    let (id, state) = line.trim().split_once(' ')?;
    let entry = match state {
        "start" => Entry::Started,
        "done" => Entry::Finished(ResultStatus::Done),
        "failed" => Entry::Finished(ResultStatus::Failed),
        "expired" => Entry::Finished(ResultStatus::Expired),
        _ => return None,
    };
    Some((id.parse().ok()?, entry))
}

fn format_line(id: Uuid, entry: Entry) -> String {
    let word = match entry {
        Entry::Started => "start",
        Entry::Finished(s) => status_word(s),
    };
    format!("{id} {word}\n")
}

/// Sổ các `cmd_id` đã nhận, ghi thêm vào cuối file.
#[derive(Debug)]
pub struct DoneLog {
    path: PathBuf,
    file: File,
    entries: HashMap<Uuid, Entry>,
    /// Thứ tự nhận lần đầu, cũ trước (để gọn file).
    order: VecDeque<Uuid>,
}

impl DoneLog {
    /// Mở (tạo nếu chưa có) và nạp `done.log`. Dòng hỏng (ví dụ dòng cuối bị
    /// cắt khi mất điện) bị bỏ qua. File quá dài thì được viết gọn lại.
    pub fn open(path: &Path) -> io::Result<Self> {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e),
        };
        let mut entries = HashMap::new();
        let mut order = VecDeque::new();
        let mut lines = 0usize;
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            lines += 1;
            match parse_line(line) {
                Some((id, entry)) => {
                    if entries.insert(id, entry).is_none() {
                        order.push_back(id);
                    }
                }
                None => tracing::warn!(path = %path.display(), "ignoring bad line in done.log"),
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let mut log = Self {
            path: path.to_owned(),
            file,
            entries,
            order,
        };
        if lines > 2 * KEEP_IDS {
            log.compact()?;
        }
        Ok(log)
    }

    pub fn get(&self, id: Uuid) -> Option<Entry> {
        self.entries.get(&id).copied()
    }

    /// Ghi một dòng và `fsync` trước khi trả về.
    pub fn record(&mut self, id: Uuid, entry: Entry) -> io::Result<()> {
        self.file.write_all(format_line(id, entry).as_bytes())?;
        self.file.sync_data()?;
        if self.entries.insert(id, entry).is_none() {
            self.order.push_back(id);
        }
        Ok(())
    }

    /// Viết lại file: mỗi `cmd_id` một dòng, chỉ giữ [`KEEP_IDS`] lệnh mới nhất.
    /// Ghi ra file tạm rồi đổi tên, nên mất điện giữa chừng không làm mất sổ.
    fn compact(&mut self) -> io::Result<()> {
        while self.order.len() > KEEP_IDS {
            if let Some(old) = self.order.pop_front() {
                self.entries.remove(&old);
            }
        }
        let mut text = String::new();
        for id in &self.order {
            if let Some(entry) = self.entries.get(id) {
                text.push_str(&format_line(*id, *entry));
            }
        }
        let tmp = self.path.with_extension("log.tmp");
        {
            let mut f = File::create(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &self.path)?;
        self.file = OpenOptions::new().append(true).open(&self.path)?;
        Ok(())
    }
}

/// Agent nên làm gì với một lệnh vừa nhận.
#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    /// Chạy lệnh: gửi `cmd_ack`, chạy, rồi gọi [`CommandGate::finish`].
    Run(Command),
    /// Không chạy; gửi ngay `cmd_result` này.
    Reply(CmdResult),
    /// Lệnh đang chạy; không làm gì.
    Ignore,
}

/// Cổng mọi lệnh phải đi qua trước khi chạy.
#[derive(Debug)]
pub struct CommandGate {
    log: DoneLog,
    running: HashSet<Uuid>,
}

impl CommandGate {
    pub fn new(log: DoneLog) -> Self {
        Self {
            log,
            running: HashSet::new(),
        }
    }

    /// Quyết định cho lệnh `cmd` nhận lúc `now` (Unix giây).
    pub fn accept(&mut self, cmd: Command, now: i64) -> Decision {
        let id = cmd.cmd_id;
        match self.log.get(id) {
            Some(Entry::Finished(status)) => {
                tracing::info!(cmd_id = %id, ?status, "command already handled; not run again");
                Decision::Reply(result(
                    id,
                    status,
                    "already handled by this agent; not run again".into(),
                ))
            }
            Some(Entry::Started) if self.running.contains(&id) => {
                tracing::debug!(cmd_id = %id, "command is still running");
                Decision::Ignore
            }
            Some(Entry::Started) => {
                tracing::warn!(cmd_id = %id, "command was interrupted; not run again");
                self.reply_final(
                    id,
                    ResultStatus::Failed,
                    "interrupted: the agent stopped while the command was running; not run again",
                )
            }
            None if cmd.expires_at <= now => {
                tracing::warn!(cmd_id = %id, expires_at = cmd.expires_at, "command expired; skipped");
                self.reply_final(
                    id,
                    ResultStatus::Expired,
                    "deadline passed before the command reached the agent; not run",
                )
            }
            None => match self.log.record(id, Entry::Started) {
                Ok(()) => {
                    self.running.insert(id);
                    Decision::Run(cmd)
                }
                // Không ghi được sổ thì không bảo đảm được "chỉ chạy một lần".
                Err(err) => {
                    tracing::error!(cmd_id = %id, error = %err, "cannot write done.log");
                    Decision::Reply(result(
                        id,
                        ResultStatus::Failed,
                        format!("cannot record the command in done.log: {err}"),
                    ))
                }
            },
        }
    }

    /// Ghi kết quả của lệnh đã chạy và dựng `cmd_result` (log giữ phần cuối,
    /// tối đa 64 KiB).
    pub fn finish(
        &mut self,
        id: Uuid,
        status: ResultStatus,
        exit_code: Option<i32>,
        log: String,
    ) -> CmdResult {
        self.running.remove(&id);
        if let Err(err) = self.log.record(id, Entry::Finished(status)) {
            // `start` đã có trong sổ nên lệnh vẫn không chạy lại.
            tracing::error!(cmd_id = %id, error = %err, "cannot write done.log");
        }
        CmdResult {
            cmd_id: id,
            status,
            exit_code,
            log: LogText::keep_tail(log),
        }
    }

    fn reply_final(&mut self, id: Uuid, status: ResultStatus, msg: &str) -> Decision {
        if let Err(err) = self.log.record(id, Entry::Finished(status)) {
            tracing::error!(cmd_id = %id, error = %err, "cannot write done.log");
        }
        Decision::Reply(result(id, status, msg.into()))
    }
}

fn result(cmd_id: Uuid, status: ResultStatus, log: String) -> CmdResult {
    CmdResult {
        cmd_id,
        status,
        exit_code: None,
        log: LogText::keep_tail(log),
    }
}
