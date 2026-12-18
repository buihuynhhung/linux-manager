//! Chạy lệnh trong task nền, tách khỏi phiên WebSocket: một lần `update` dài
//! không chặn heartbeat, và lệnh vẫn chạy tiếp nếu kết nối rớt giữa chừng.
//!
//! `cmd_ack` / `cmd_result` đi qua hộp thư ([`Outbox`]); phiên đang mở lấy ra
//! và gửi lên server. Tin nhắn mất cùng kết nối thì không sao: server gửi lại
//! lệnh chưa có kết quả khi agent nối lại, và [`CommandGate`] trả lại kết quả
//! đã ghi trong `done.log`.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use fm_proto::{Action, AgentMessage, CmdAck, Command, ResultStatus};
use tokio::sync::{mpsc, oneshot};

use crate::actions::{self, Outcome, Power};
use crate::commands::{CommandGate, Decision};
use crate::inventory::InventoryHandle;
use crate::system::System;
use crate::unix_now;

/// Reboot/shutdown chờ `cmd_result` được ghi xuống kết nối tối đa chừng này
/// rồi mới gọi `systemctl` (mất mạng thì vẫn tắt; server lấy kết quả sau).
pub const RESULT_SEND_WAIT: Duration = Duration::from_secs(10);

/// Một tin nhắn chờ gửi lên server.
#[derive(Debug)]
pub struct Outgoing {
    pub msg: AgentMessage,
    /// Báo lại khi tin đã được ghi xuống WebSocket.
    pub sent: Option<oneshot::Sender<()>>,
}

pub type Outbox = mpsc::UnboundedReceiver<Outgoing>;

struct Inner<S> {
    gate: Mutex<CommandGate>,
    system: S,
    inventory: InventoryHandle,
    out: mpsc::UnboundedSender<Outgoing>,
    /// update/reboot/shutdown chạy lần lượt, không chồng lên nhau.
    busy: Arc<tokio::sync::Mutex<()>>,
}

pub struct Executor<S> {
    inner: Arc<Inner<S>>,
}

impl<S> Clone for Executor<S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<S: System> Executor<S> {
    pub fn new(gate: CommandGate, system: S, inventory: InventoryHandle) -> (Self, Outbox) {
        let (out, outbox) = mpsc::unbounded_channel();
        let inner = Inner {
            gate: Mutex::new(gate),
            system,
            inventory,
            out,
            busy: Arc::new(tokio::sync::Mutex::new(())),
        };
        (
            Self {
                inner: Arc::new(inner),
            },
            outbox,
        )
    }

    /// Khóa "đang bận" của update/reboot/shutdown, dùng chung với tự cập nhật
    /// agent để `dpkg -i` không chạy chồng lên một lệnh.
    pub fn busy_lock(&self) -> Arc<tokio::sync::Mutex<()>> {
        self.inner.busy.clone()
    }

    /// Nhận một lệnh từ server; trả về ngay, lệnh chạy trong task riêng.
    pub fn handle(&self, cmd: Command) {
        let decision = self.inner.gate().accept(cmd, unix_now());
        match decision {
            Decision::Ignore => {}
            Decision::Reply(result) => self.inner.push(AgentMessage::CmdResult(result), None),
            Decision::Run(cmd) => {
                self.inner
                    .push(AgentMessage::CmdAck(CmdAck { cmd_id: cmd.cmd_id }), None);
                let inner = self.inner.clone();
                tokio::spawn(async move { inner.run(cmd).await });
            }
        }
    }
}

impl<S: System> Inner<S> {
    fn gate(&self) -> std::sync::MutexGuard<'_, CommandGate> {
        self.gate.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, msg: AgentMessage, sent: Option<oneshot::Sender<()>>) {
        // Bên nhận chỉ mất khi agent đang dừng.
        let _ = self.out.send(Outgoing { msg, sent });
    }

    /// Ghi kết quả vào `done.log` rồi xếp `cmd_result` vào hộp thư.
    fn finish(&self, cmd: &Command, outcome: Outcome) -> oneshot::Receiver<()> {
        tracing::info!(
            cmd_id = %cmd.cmd_id,
            status = ?outcome.status,
            exit_code = outcome.exit_code,
            "command finished"
        );
        let result = self
            .gate()
            .finish(cmd.cmd_id, outcome.status, outcome.exit_code, outcome.log);
        let (tx, rx) = oneshot::channel();
        self.push(AgentMessage::CmdResult(result), Some(tx));
        rx
    }

    async fn run(&self, cmd: Command) {
        let cmd_id = cmd.cmd_id;
        match &cmd.action {
            Action::Refresh => {
                tracing::info!(%cmd_id, "refresh requested by server");
                self.inventory.request_refresh();
                let outcome = Outcome {
                    status: ResultStatus::Done,
                    exit_code: None,
                    log: "inventory refresh requested".into(),
                };
                self.finish(&cmd, outcome);
            }
            Action::Update(params) => {
                let _busy = self.busy.lock().await;
                tracing::info!(%cmd_id, mode = ?params.mode, "update started");
                let outcome = actions::update(&self.system, params.mode, params.low_priority).await;
                // Thu lại inventory: số bản cập nhật, cờ cần khởi động lại.
                self.inventory.request_refresh();
                self.finish(&cmd, outcome);
            }
            Action::Reboot(params) | Action::Shutdown(params) => {
                let power = if matches!(cmd.action, Action::Reboot(_)) {
                    Power::Reboot
                } else {
                    Power::Shutdown
                };
                let _busy = self.busy.lock().await;
                tracing::info!(%cmd_id, ?power, delay_min = params.delay_min.get(), "power command started");
                let outcome = actions::announce_and_wait(&self.system, power, params).await;
                // Gửi cmd_result trước, rồi mới gọi systemctl.
                let sent = self.finish(&cmd, outcome);
                if tokio::time::timeout(RESULT_SEND_WAIT, sent).await.is_err() {
                    tracing::warn!(%cmd_id, "result not delivered yet; continuing");
                }
                actions::power_off(&self.system, power).await;
            }
        }
    }
}
