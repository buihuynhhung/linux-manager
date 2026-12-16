//! Presence: máy có kết nối WebSocket đang mở là online; quá 90 giây không
//! có heartbeat thì đánh dấu offline và đóng kết nối.
//!
//! Trong phiên, lệnh trong hàng đợi (`commands`) được gửi xuống ngay khi máy
//! online và mỗi khi admin tạo lệnh mới ([`Registry::kick`]).
//!
//! Logic phiên được tách khỏi WebSocket ([`Transport`]) và DB ([`StateStore`])
//! để test được bằng bản giả với thời gian giả (`tokio::time::pause`).

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use fm_proto::{
    AgentFrame, AgentMessage, CmdAck, CmdResult, Command, Heartbeat, HeartbeatInterval, Hello,
    Inventory, InventoryHash, PROTO_VERSION, ServerFrame, ServerMessage, Welcome,
};
use tokio::sync::{Notify, oneshot};
use tokio::time::{Instant, sleep_until, timeout};

/// Quá thời gian này không có heartbeat thì máy bị coi là offline.
pub const PRESENCE_TIMEOUT: Duration = Duration::from_secs(90);
/// Agent phải gửi `hello` trong khoảng này sau khi mở WebSocket.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// Phiên bản giao thức server chấp nhận: hiện tại và cũ hơn một bản.
pub fn version_supported(v: u16) -> bool {
    v == PROTO_VERSION || v.checked_add(1) == Some(PROTO_VERSION)
}

/// Kênh hai chiều với agent (WebSocket trong thực tế, kênh giả trong test).
pub trait Transport: Send {
    /// Khung tiếp theo; `None` khi agent đóng kết nối.
    fn recv(&mut self) -> impl Future<Output = Option<anyhow::Result<AgentFrame>>> + Send;
    fn send(&mut self, frame: &ServerFrame) -> impl Future<Output = anyhow::Result<()>> + Send;
    fn close(&mut self) -> impl Future<Output = ()> + Send;
}

/// Nơi ghi trạng thái máy (SQLite trong thực tế).
pub trait StateStore: Send + Sync {
    fn online(
        &self,
        machine_id: i64,
        hello: &Hello,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
    fn heartbeat(
        &self,
        machine_id: i64,
        hb: &Heartbeat,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
    fn offline(&self, machine_id: i64) -> impl Future<Output = anyhow::Result<()>> + Send;
    /// Hash của inventory đang lưu; `None` nếu chưa có.
    fn inventory_hash(
        &self,
        machine_id: i64,
    ) -> impl Future<Output = anyhow::Result<Option<InventoryHash>>> + Send;
    /// Ghi inventory mới (ghi đè, thay cả bộ gói).
    fn inventory(
        &self,
        machine_id: i64,
        inv: &Inventory,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
    /// Lệnh cần gửi xuống máy (xem [`crate::commands::deliverable`]).
    fn deliverable(
        &self,
        machine_id: i64,
        which: Deliver,
    ) -> impl Future<Output = anyhow::Result<Vec<Command>>> + Send;
    /// Lệnh đã được ghi xuống kết nối.
    fn command_sent(
        &self,
        machine_id: i64,
        cmd: &Command,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
    fn command_ack(
        &self,
        machine_id: i64,
        ack: &CmdAck,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
    fn command_result(
        &self,
        machine_id: i64,
        result: &CmdResult,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
}

pub use crate::commands::Deliver;

#[derive(Debug, Clone, Copy)]
pub struct PresenceConfig {
    pub timeout: Duration,
    pub hello_timeout: Duration,
    pub heartbeat_interval: HeartbeatInterval,
    /// Gói agent đã ký mà server đang phát; gửi trong `welcome`.
    pub agent_update: Option<fm_proto::AgentUpdate>,
}

impl Default for PresenceConfig {
    fn default() -> Self {
        Self {
            timeout: PRESENCE_TIMEOUT,
            hello_timeout: HELLO_TIMEOUT,
            heartbeat_interval: HeartbeatInterval::DEFAULT,
            agent_update: None,
        }
    }
}

/// Kết nối đang mở của một máy.
#[derive(Debug)]
struct Conn {
    id: u64,
    /// Báo kết nối này đóng lại.
    close: oneshot::Sender<()>,
    /// Báo phiên có lệnh mới trong hàng đợi.
    kick: Arc<Notify>,
}

type Connections = HashMap<i64, Conn>;

/// Các kết nối đang mở, mỗi máy tối đa một. Kết nối mới đẩy kết nối cũ ra.
#[derive(Debug, Clone, Default)]
pub struct Registry {
    inner: Arc<Mutex<Connections>>,
    next_conn: Arc<AtomicU64>,
    /// Giữ trong lúc đổi online/offline (đăng ký + ghi DB) để hai phiên của
    /// cùng máy không ghi chéo nhau: phiên cũ vừa hết hạn đúng lúc agent nối
    /// lại không được ghi `online = 0` sau khi phiên mới đã ghi `online = 1`.
    transition: Arc<tokio::sync::Mutex<()>>,
}

impl Registry {
    fn lock(&self) -> std::sync::MutexGuard<'_, Connections> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ghi nhận kết nối mới; báo kết nối cũ (nếu có) đóng lại.
    fn register(&self, machine_id: i64) -> (u64, oneshot::Receiver<()>, Arc<Notify>) {
        let id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        let (close, rx) = oneshot::channel();
        let kick = Arc::new(Notify::new());
        let conn = Conn {
            id,
            close,
            kick: kick.clone(),
        };
        if let Some(old) = self.lock().insert(machine_id, conn) {
            let _ = old.close.send(());
        }
        (id, rx, kick)
    }

    /// Bỏ kết nối `conn`; trả `true` nếu nó vẫn là kết nối hiện tại của máy.
    fn unregister(&self, machine_id: i64, conn: u64) -> bool {
        let mut map = self.lock();
        match map.get(&machine_id) {
            Some(current) if current.id == conn => {
                map.remove(&machine_id);
                true
            }
            _ => false,
        }
    }

    pub fn is_online(&self, machine_id: i64) -> bool {
        self.lock().contains_key(&machine_id)
    }

    /// Đóng kết nối của máy (dùng khi thu hồi máy). Entry được giữ lại để
    /// phiên tự dọn và đánh dấu offline khi kết thúc.
    pub fn disconnect(&self, machine_id: i64) {
        if let Some(entry) = self.lock().get_mut(&machine_id) {
            let (spare, _) = oneshot::channel();
            let tx = std::mem::replace(&mut entry.close, spare);
            let _ = tx.send(());
        }
    }

    /// Báo phiên của máy (nếu đang online) rằng có lệnh mới cần gửi. Máy
    /// offline thì không làm gì: lệnh được gửi khi máy kết nối lại.
    pub fn kick(&self, machine_id: i64) {
        if let Some(entry) = self.lock().get(&machine_id) {
            entry.kick.notify_one();
        }
    }
}

/// Phiên kết thúc vì sao.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEnd {
    /// Agent đóng kết nối hoặc kết nối bị đứt.
    Closed,
    /// Quá thời gian chờ heartbeat.
    TimedOut,
    /// Máy mở kết nối mới (kết nối này bị thay), hoặc bị đóng qua
    /// [`Registry::disconnect`].
    Replaced,
    /// Agent gửi sai giao thức.
    Protocol(String),
    /// Lỗi phía server (ví dụ ghi DB thất bại).
    Internal(String),
}

/// Chạy một phiên cho máy đã xác thực bằng chứng chỉ client.
pub async fn run_session<T: Transport, S: StateStore>(
    machine_id: i64,
    mut transport: T,
    store: &S,
    registry: &Registry,
    cfg: &PresenceConfig,
) -> SessionEnd {
    // 1. Chờ hello.
    let hello = match timeout(cfg.hello_timeout, transport.recv()).await {
        Err(_) => return close(transport, SessionEnd::Protocol("no hello".into())).await,
        Ok(None) => return SessionEnd::Closed,
        Ok(Some(Err(err))) => return close(transport, SessionEnd::Protocol(err.to_string())).await,
        Ok(Some(Ok(frame))) => match check_frame(frame) {
            Ok(AgentMessage::Hello(hello)) => hello,
            Ok(other) => {
                let msg = format!("expected hello, got {}", message_name(&other));
                return close(transport, SessionEnd::Protocol(msg)).await;
            }
            Err(end) => return close(transport, end).await,
        },
    };

    // 2. Đáp welcome; xin inventory nếu hash trong hello khác bản đang lưu.
    let stored = match store.inventory_hash(machine_id).await {
        Ok(h) => h,
        Err(err) => {
            tracing::error!(machine_id, error = %err, "cannot read inventory hash");
            return close(transport, SessionEnd::Internal(err.to_string())).await;
        }
    };
    let want_inventory = hello.inventory_hash.is_none() || hello.inventory_hash != stored;
    let welcome = ServerFrame::new(ServerMessage::Welcome(Welcome {
        server_time: crate::unix_now(),
        heartbeat_interval_s: cfg.heartbeat_interval,
        want_inventory,
        agent_update: cfg.agent_update,
    }));
    if transport.send(&welcome).await.is_err() {
        return SessionEnd::Closed;
    }

    // 3. Online.
    let transition = registry.transition.clone().lock_owned().await;
    let (conn, mut replaced, kick) = registry.register(machine_id);
    let marked = store.online(machine_id, &hello).await;
    drop(transition);
    if let Err(err) = marked {
        tracing::error!(machine_id, error = %err, "cannot mark machine online");
        let end = SessionEnd::Internal(err.to_string());
        return finish(machine_id, conn, transport, store, registry, end).await;
    }
    tracing::info!(
        machine_id,
        hostname = hello.hostname.as_str(),
        agent_version = hello.agent_version,
        "machine online"
    );

    // 4. Gửi mọi lệnh còn chờ (kể cả lệnh tạo lúc máy offline).
    if let Err(end) = deliver(machine_id, &mut transport, store, Deliver::All).await {
        return finish(machine_id, conn, transport, store, registry, end).await;
    }

    // 5. Nhận heartbeat cho tới khi hết hạn, bị thay thế hoặc ngắt.
    let mut deadline = Instant::now() + cfg.timeout;
    let end = loop {
        tokio::select! {
            _ = &mut replaced => break SessionEnd::Replaced,
            () = kick.notified() => {
                if let Err(end) = deliver(machine_id, &mut transport, store, Deliver::New).await {
                    break end;
                }
            }
            () = sleep_until(deadline) => break SessionEnd::TimedOut,
            frame = transport.recv() => {
                let msg = match frame {
                    None => break SessionEnd::Closed,
                    Some(Err(err)) => break SessionEnd::Protocol(err.to_string()),
                    Some(Ok(frame)) => match check_frame(frame) {
                        Ok(msg) => msg,
                        Err(end) => break end,
                    },
                };
                match msg {
                    AgentMessage::Heartbeat(hb) => {
                        deadline = Instant::now() + cfg.timeout;
                        if let Err(err) = store.heartbeat(machine_id, &hb).await {
                            tracing::error!(machine_id, error = %err, "cannot save heartbeat");
                            break SessionEnd::Internal(err.to_string());
                        }
                    }
                    AgentMessage::Hello(_) => {
                        break SessionEnd::Protocol("hello sent twice".into());
                    }
                    AgentMessage::Inventory(inv) => {
                        if let Err(err) = store.inventory(machine_id, &inv).await {
                            tracing::error!(machine_id, error = %err, "cannot save inventory");
                            break SessionEnd::Internal(err.to_string());
                        }
                        tracing::info!(
                            machine_id,
                            hash = %inv.hash,
                            packages = inv.packages.len(),
                            "inventory saved"
                        );
                    }
                    AgentMessage::CmdAck(ack) => {
                        if let Err(err) = store.command_ack(machine_id, &ack).await {
                            tracing::error!(machine_id, error = %err, "cannot save cmd_ack");
                            break SessionEnd::Internal(err.to_string());
                        }
                    }
                    AgentMessage::CmdResult(result) => {
                        if let Err(err) = store.command_result(machine_id, &result).await {
                            tracing::error!(machine_id, error = %err, "cannot save cmd_result");
                            break SessionEnd::Internal(err.to_string());
                        }
                    }
                }
            }
        }
    };
    finish(machine_id, conn, transport, store, registry, end).await
}

/// Gửi các lệnh trong hàng đợi xuống agent; lệnh chỉ thành `sent` sau khi đã
/// ghi được xuống kết nối.
async fn deliver<T: Transport, S: StateStore>(
    machine_id: i64,
    transport: &mut T,
    store: &S,
    which: Deliver,
) -> Result<(), SessionEnd> {
    let cmds = store.deliverable(machine_id, which).await.map_err(|err| {
        tracing::error!(machine_id, error = %err, "cannot read command queue");
        SessionEnd::Internal(err.to_string())
    })?;
    for cmd in cmds {
        let frame = ServerFrame::new(ServerMessage::Command(cmd.clone()));
        if transport.send(&frame).await.is_err() {
            return Err(SessionEnd::Closed);
        }
        store.command_sent(machine_id, &cmd).await.map_err(|err| {
            tracing::error!(machine_id, error = %err, "cannot mark command sent");
            SessionEnd::Internal(err.to_string())
        })?;
        tracing::info!(machine_id, cmd_id = %cmd.cmd_id, "command sent");
    }
    Ok(())
}

fn check_frame(frame: AgentFrame) -> Result<AgentMessage, SessionEnd> {
    if version_supported(frame.v) {
        Ok(frame.msg)
    } else {
        Err(SessionEnd::Protocol(format!(
            "unsupported protocol version {}",
            frame.v
        )))
    }
}

fn message_name(msg: &AgentMessage) -> &'static str {
    match msg {
        AgentMessage::Hello(_) => "hello",
        AgentMessage::Heartbeat(_) => "heartbeat",
        AgentMessage::Inventory(_) => "inventory",
        AgentMessage::CmdAck(_) => "cmd_ack",
        AgentMessage::CmdResult(_) => "cmd_result",
    }
}

async fn close<T: Transport>(mut transport: T, end: SessionEnd) -> SessionEnd {
    transport.close().await;
    end
}

async fn finish<T: Transport, S: StateStore>(
    machine_id: i64,
    conn: u64,
    transport: T,
    store: &S,
    registry: &Registry,
    end: SessionEnd,
) -> SessionEnd {
    // Bị thay thế thì kết nối mới đang giữ trạng thái online; không đụng vào.
    let transition = registry.transition.clone().lock_owned().await;
    if registry.unregister(machine_id, conn) {
        if let Err(err) = store.offline(machine_id).await {
            tracing::error!(machine_id, error = %err, "cannot mark machine offline");
        }
        drop(transition);
        tracing::info!(machine_id, reason = ?end, "machine offline");
    } else {
        drop(transition);
        tracing::info!(machine_id, reason = ?end, "connection replaced");
    }
    if end != SessionEnd::Closed {
        let mut transport = transport;
        transport.close().await;
    }
    end
}
