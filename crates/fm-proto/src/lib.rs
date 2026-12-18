//! Kiểu tin nhắn dùng chung giữa `fm-agent` và `fm-server`.
//!
//! Mỗi khung trên WebSocket là một object JSON phẳng có `type` và `v`.
//! Hai chiều dùng hai enum riêng ([`AgentMessage`], [`ServerMessage`]) nên một
//! bên không thể nhận nhầm tin nhắn của chiều ngược lại.
//!
//! Mọi tham số có giới hạn đều dùng kiểu bọc trong [`bounded`], nên giá trị
//! ngoài phạm vi bị từ chối ngay khi deserialize.

pub mod agent;
pub mod bounded;
pub mod enroll;
mod error;
pub mod hex;
pub mod server;
pub mod update;

use serde::{Deserialize, Serialize};

pub use agent::{
    AgentMessage, CmdAck, CmdResult, DiskUsage, Hardware, Heartbeat, Hello, Inventory,
    InventoryHash, NetIface, OsInfo, Package, PackageSource, PendingUpdate, ResultStatus, TopProc,
    TopProcs, UserActivity,
};
pub use bounded::{CpuPct, DelayMin, HeartbeatInterval, LogText, NotifyMessage};
pub use enroll::{EnrollRequest, EnrollResponse, EnrollToken, Fingerprint, Hostname, TokenSecret};
pub use error::ProtoError;
pub use server::{Action, Command, PowerParams, ServerMessage, UpdateMode, UpdateParams, Welcome};
pub use update::{AgentUpdate, AgentVersion, PackageHash, SignedManifest};
pub use uuid::Uuid;

/// Phiên bản giao thức hiện tại, gửi trong trường `v` của mọi khung.
pub const PROTO_VERSION: u16 = 1;

/// Một khung tin nhắn: `v` cùng các trường của `msg` (gồm cả `type`) ở cùng cấp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame<T> {
    pub v: u16,
    #[serde(flatten)]
    pub msg: T,
}

impl<T> Frame<T> {
    /// Tạo khung với phiên bản giao thức hiện tại.
    pub fn new(msg: T) -> Self {
        Self {
            v: PROTO_VERSION,
            msg,
        }
    }
}

/// Khung agent gửi lên server.
pub type AgentFrame = Frame<AgentMessage>;
/// Khung server gửi xuống agent.
pub type ServerFrame = Frame<ServerMessage>;
