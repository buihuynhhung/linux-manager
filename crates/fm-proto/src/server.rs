//! Tin nhắn chiều Server → Agent.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::bounded::{DelayMin, HeartbeatInterval, NotifyMessage};

/// Mọi tin nhắn server gửi xuống agent. Trường `type` chọn biến thể.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    Welcome(Welcome),
    Command(Command),
}

/// Đáp lại `hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Welcome {
    /// Unix timestamp (giây).
    pub server_time: i64,
    pub heartbeat_interval_s: HeartbeatInterval,
    /// Server chưa có inventory ứng với hash trong `hello` (hoặc `hello` không
    /// có hash): agent gửi inventory ngay khi có. Thiếu trường này (server cũ)
    /// thì coi là `false`.
    #[serde(default)]
    pub want_inventory: bool,
    /// Server có gói agent đã ký (bước 3.3). Thiếu trường này (server cũ hoặc
    /// chưa có gói ký) thì không có bản mới; agent cũ bỏ qua trường lạ.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_update: Option<crate::update::AgentUpdate>,
}

/// Một lệnh cho agent. Trên dây, `action` và `params` nằm cùng cấp với `cmd_id`:
///
/// ```json
/// {"type":"command","v":1,"cmd_id":"…","expires_at":1765790000,
///  "action":"reboot","params":{"delay_min":5,"message":"Bảo trì"}}
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Command {
    pub cmd_id: Uuid,
    /// Hạn chót, Unix timestamp (giây). Quá hạn thì agent bỏ lệnh.
    pub expires_at: i64,
    #[serde(flatten)]
    pub action: Action,
}

/// Bốn action cố định. Không có biến thể nào chạy lệnh tùy ý.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", content = "params", rename_all = "snake_case")]
pub enum Action {
    Refresh,
    Update(UpdateParams),
    Reboot(PowerParams),
    Shutdown(PowerParams),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateParams {
    pub mode: UpdateMode,
    /// Chạy apt với độ ưu tiên CPU và đĩa thấp (`nice`, `ionice`) để người
    /// đang dùng máy ít bị chậm; dùng cho lệnh tự cập nhật khi máy rảnh.
    /// Thiếu trường này (server cũ) là `false`; agent cũ bỏ qua trường lạ.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub low_priority: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateMode {
    /// Chỉ cài bản vá bảo mật (`unattended-upgrade`).
    Security,
    /// `apt-get dist-upgrade` + `snap refresh`.
    All,
}

/// Tham số cho `reboot` và `shutdown`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerParams {
    pub delay_min: DelayMin,
    pub message: NotifyMessage,
}
