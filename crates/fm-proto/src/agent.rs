//! Tin nhắn chiều Agent → Server.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::bounded::{CpuPct, LogText};
use crate::enroll::Hostname;
use crate::{ProtoError, hex};

/// Mọi tin nhắn agent gửi lên server. Trường `type` chọn biến thể.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMessage {
    Hello(Hello),
    Heartbeat(Heartbeat),
    /// Đóng hộp vì lớn hơn nhiều so với các biến thể khác; JSON không đổi.
    Inventory(Box<Inventory>),
    CmdAck(CmdAck),
    CmdResult(CmdResult),
}

/// Gửi ngay sau khi kết nối.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub agent_version: String,
    pub hostname: Hostname,
    /// Hash của inventory gần nhất đã gửi; `None` nếu chưa từng gửi.
    pub inventory_hash: Option<InventoryHash>,
}

/// Gửi mỗi chu kỳ heartbeat (mặc định 30 giây).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub cpu_pct: CpuPct,
    /// Byte.
    pub mem_used: u64,
    /// Byte.
    pub mem_total: u64,
    pub disks: Vec<DiskUsage>,
    pub uptime_s: u64,
    pub ips: Vec<IpAddr>,
    pub logged_users: Vec<String>,
    /// Người dùng có đang thao tác trên máy không (logind). Thiếu trường này
    /// (agent cũ, hoặc agent không đọc được logind) thì server chỉ biết
    /// `logged_users`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_activity: Option<UserActivity>,
    /// Các tiến trình ngốn CPU nhất trong chu kỳ vừa qua (tối đa
    /// [`TOP_PROCS_MAX`]), để server phát hiện tiến trình chiếm CPU bất thường
    /// kéo dài. Thiếu trường này (agent cũ) thì server không xét.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_procs: Option<TopProcs>,
}

/// Số tiến trình tối đa trong `heartbeat.top_procs`.
pub const TOP_PROCS_MAX: usize = 5;
/// Độ dài tối đa (byte) của tên tiến trình và tên user.
pub const PROC_NAME_MAX_BYTES: usize = 64;
/// Độ dài tối đa (byte) của đường dẫn exe.
pub const PROC_EXE_MAX_BYTES: usize = 512;

/// Một tiến trình đang chiếm CPU.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "TopProcRaw", into = "TopProcRaw")]
pub struct TopProc {
    pid: u32,
    name: String,
    exe: Option<String>,
    user: Option<String>,
    cpu_pct: CpuPct,
}

#[derive(Serialize, Deserialize)]
struct TopProcRaw {
    pid: u32,
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user: Option<String>,
    cpu_pct: CpuPct,
}

impl TopProc {
    /// `cpu_pct` tính trên toàn máy (100 = mọi lõi bận). `exe` kết thúc bằng
    /// `" (deleted)"` khi file đã bị xóa khỏi đĩa (như `/proc/<pid>/exe`).
    pub fn new(
        pid: u32,
        name: String,
        exe: Option<String>,
        user: Option<String>,
        cpu_pct: CpuPct,
    ) -> Result<Self, ProtoError> {
        let ok = |s: &str, max: usize| s.len() <= max && !s.chars().any(char::is_control);
        if name.is_empty() || !ok(&name, PROC_NAME_MAX_BYTES) {
            return Err(ProtoError::InvalidProcess);
        }
        if exe.as_deref().is_some_and(|e| !ok(e, PROC_EXE_MAX_BYTES)) {
            return Err(ProtoError::InvalidProcess);
        }
        if user.as_deref().is_some_and(|u| !ok(u, PROC_NAME_MAX_BYTES)) {
            return Err(ProtoError::InvalidProcess);
        }
        Ok(Self {
            pid,
            name,
            exe,
            user,
            cpu_pct,
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn exe(&self) -> Option<&str> {
        self.exe.as_deref()
    }
    pub fn user(&self) -> Option<&str> {
        self.user.as_deref()
    }
    pub fn cpu_pct(&self) -> CpuPct {
        self.cpu_pct
    }
}

impl TryFrom<TopProcRaw> for TopProc {
    type Error = ProtoError;
    fn try_from(r: TopProcRaw) -> Result<Self, Self::Error> {
        Self::new(r.pid, r.name, r.exe, r.user, r.cpu_pct)
    }
}

impl From<TopProc> for TopProcRaw {
    fn from(p: TopProc) -> Self {
        Self {
            pid: p.pid,
            name: p.name,
            exe: p.exe,
            user: p.user,
            cpu_pct: p.cpu_pct,
        }
    }
}

/// Danh sách tiến trình ngốn CPU, tối đa [`TOP_PROCS_MAX`] phần tử.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(try_from = "Vec<TopProc>", into = "Vec<TopProc>")]
pub struct TopProcs(Vec<TopProc>);

impl TopProcs {
    pub fn new(procs: Vec<TopProc>) -> Result<Self, ProtoError> {
        if procs.len() > TOP_PROCS_MAX {
            return Err(ProtoError::TooManyProcesses(procs.len()));
        }
        Ok(Self(procs))
    }

    pub fn as_slice(&self) -> &[TopProc] {
        &self.0
    }
}

impl TryFrom<Vec<TopProc>> for TopProcs {
    type Error = ProtoError;
    fn try_from(v: Vec<TopProc>) -> Result<Self, Self::Error> {
        Self::new(v)
    }
}

impl From<TopProcs> for Vec<TopProc> {
    fn from(v: TopProcs) -> Self {
        v.0
    }
}

/// Mức hoạt động của người dùng trên máy, gộp mọi phiên đăng nhập (lớp `user`
/// của logind: desktop, tty, ssh).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum UserActivity {
    /// Không có phiên người dùng nào.
    NoSession,
    /// Có ít nhất một phiên đang được dùng (không rảnh, không khóa màn hình).
    Active,
    /// Mọi phiên đều rảnh hoặc khóa màn hình, ít nhất `idle_s` giây.
    Idle { idle_s: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskUsage {
    pub mount: String,
    /// Byte.
    pub total: u64,
    /// Byte.
    pub used: u64,
}

/// SHA-256 của nội dung inventory, trên dây là 64 ký tự hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct InventoryHash([u8; 32]);

impl InventoryHash {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for InventoryHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(&self.0))
    }
}

impl FromStr for InventoryHash {
    type Err = ProtoError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        hex::decode_array(s)
            .map(Self)
            .ok_or(ProtoError::InvalidInventoryHash)
    }
}

impl TryFrom<String> for InventoryHash {
    type Error = ProtoError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<InventoryHash> for String {
    fn from(h: InventoryHash) -> Self {
        h.to_string()
    }
}

/// Gửi khi hash thay đổi hoặc khi server yêu cầu (`refresh`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    pub hash: InventoryHash,
    pub hardware: Hardware,
    pub os: OsInfo,
    pub network: Vec<NetIface>,
    pub packages: Vec<Package>,
    pub updates: Vec<PendingUpdate>,
    pub reboot_required: bool,
    /// `unattended-upgrades` của Ubuntu có đang tự cài bản vá hằng ngày không.
    /// `None`: agent cũ hoặc không xác định được.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_upgrades: Option<bool>,
}

/// Các trường đọc từ `/sys/class/dmi/id/*` có thể thiếu (máy ảo), nên là `Option`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hardware {
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub bios_version: Option<String>,
    pub bios_date: Option<String>,
    pub cpu_model: String,
    pub cpu_cores: u32,
    /// Byte.
    pub mem_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsInfo {
    /// `ID` trong `/etc/os-release`, ví dụ `ubuntu`.
    pub id: String,
    /// `VERSION_ID`, ví dụ `24.04`.
    pub version_id: String,
    pub pretty_name: String,
    pub kernel: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetIface {
    pub name: String,
    pub mac: Option<String>,
    pub ips: Vec<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    pub name: String,
    pub version: String,
    pub source: PackageSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageSource {
    Deb,
    Snap,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingUpdate {
    pub name: String,
    /// Phiên bản sẽ được cài.
    pub version: String,
    pub security: bool,
}

/// Gửi ngay khi nhận `command`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CmdAck {
    pub cmd_id: Uuid,
}

/// Gửi khi lệnh chạy xong (hoặc bị bỏ vì quá hạn).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CmdResult {
    pub cmd_id: Uuid,
    pub status: ResultStatus,
    pub exit_code: Option<i32>,
    pub log: LogText,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultStatus {
    Done,
    Failed,
    /// Lệnh tới agent khi đã quá hạn chót nên không chạy.
    Expired,
}
