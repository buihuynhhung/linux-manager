//! Các kiểu bọc có kiểm tra phạm vi.
//!
//! Mỗi kiểu dùng `#[serde(try_from = ...)]`, nên giá trị sai bị từ chối ngay
//! lúc deserialize. Không có cách tạo giá trị sai: trường bên trong là private
//! và constructor trả `Result`.

use serde::{Deserialize, Serialize};

use crate::ProtoError;

/// Thời gian chờ tối đa trước khi reboot/shutdown, tính bằng phút.
pub const DELAY_MIN_MAX: u8 = 30;
/// Kích thước tối đa của log trong `cmd_result`.
pub const LOG_MAX_BYTES: usize = 64 * 1024;
/// Độ dài tối đa của lời nhắn gửi tới người dùng máy trạm.
pub const NOTIFY_MESSAGE_MAX_BYTES: usize = 500;
/// Chu kỳ heartbeat nhỏ nhất server được phép yêu cầu.
pub const HEARTBEAT_INTERVAL_MIN_S: u32 = 5;
/// Chu kỳ heartbeat lớn nhất server được phép yêu cầu.
pub const HEARTBEAT_INTERVAL_MAX_S: u32 = 300;

/// Số phút chờ trước khi reboot/shutdown, trong khoảng 0–30.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct DelayMin(u8);

impl DelayMin {
    pub fn new(minutes: u8) -> Result<Self, ProtoError> {
        if minutes <= DELAY_MIN_MAX {
            Ok(Self(minutes))
        } else {
            Err(ProtoError::DelayOutOfRange(minutes))
        }
    }

    pub fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for DelayMin {
    type Error = ProtoError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        Self::new(v)
    }
}

impl From<DelayMin> for u8 {
    fn from(v: DelayMin) -> Self {
        v.0
    }
}

/// Log của một lệnh, tối đa 64 KiB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LogText(String);

impl LogText {
    pub fn new(text: String) -> Result<Self, ProtoError> {
        if text.len() <= LOG_MAX_BYTES {
            Ok(Self(text))
        } else {
            Err(ProtoError::LogTooLong(text.len()))
        }
    }

    /// Giữ lại phần cuối của log nếu quá dài (lỗi của apt thường nằm ở cuối),
    /// cắt ở ranh giới ký tự UTF-8. Dùng ở agent trước khi gửi `cmd_result`.
    pub fn keep_tail(mut text: String) -> Self {
        if text.len() > LOG_MAX_BYTES {
            let mut start = text.len() - LOG_MAX_BYTES;
            while !text.is_char_boundary(start) {
                start += 1;
            }
            text.drain(..start);
        }
        Self(text)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for LogText {
    type Error = ProtoError;
    fn try_from(v: String) -> Result<Self, Self::Error> {
        Self::new(v)
    }
}

impl From<LogText> for String {
    fn from(v: LogText) -> Self {
        v.0
    }
}

/// Lời nhắn hiển thị cho người đang dùng máy (qua `notify-send`).
/// Tối đa 500 byte, không chứa ký tự điều khiển ngoài `\n`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NotifyMessage(String);

impl NotifyMessage {
    pub fn new(text: String) -> Result<Self, ProtoError> {
        if text.len() > NOTIFY_MESSAGE_MAX_BYTES {
            return Err(ProtoError::MessageTooLong(text.len()));
        }
        if text.chars().any(|c| c.is_control() && c != '\n') {
            return Err(ProtoError::MessageControlChar);
        }
        Ok(Self(text))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for NotifyMessage {
    type Error = ProtoError;
    fn try_from(v: String) -> Result<Self, Self::Error> {
        Self::new(v)
    }
}

impl From<NotifyMessage> for String {
    fn from(v: NotifyMessage) -> Self {
        v.0
    }
}

/// Chu kỳ heartbeat (giây) server yêu cầu agent dùng, trong khoảng 5–300.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct HeartbeatInterval(u32);

impl HeartbeatInterval {
    /// Mặc định 30 giây theo thiết kế.
    pub const DEFAULT: Self = Self(30);

    pub fn new(seconds: u32) -> Result<Self, ProtoError> {
        if (HEARTBEAT_INTERVAL_MIN_S..=HEARTBEAT_INTERVAL_MAX_S).contains(&seconds) {
            Ok(Self(seconds))
        } else {
            Err(ProtoError::IntervalOutOfRange(seconds))
        }
    }

    pub fn get(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for HeartbeatInterval {
    type Error = ProtoError;
    fn try_from(v: u32) -> Result<Self, Self::Error> {
        Self::new(v)
    }
}

impl From<HeartbeatInterval> for u32 {
    fn from(v: HeartbeatInterval) -> Self {
        v.0
    }
}

/// Tải CPU tính theo phần trăm, hữu hạn và trong khoảng 0–100.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "f32", into = "f32")]
pub struct CpuPct(f32);

impl CpuPct {
    pub fn new(pct: f32) -> Result<Self, ProtoError> {
        if pct.is_finite() && (0.0..=100.0).contains(&pct) {
            Ok(Self(pct))
        } else {
            Err(ProtoError::CpuPctOutOfRange)
        }
    }

    /// Kẹp về 0–100 (NaN thành 0), dùng ở agent cho số đọc từ hệ thống.
    pub fn clamped(pct: f32) -> Self {
        if pct.is_nan() {
            Self(0.0)
        } else {
            Self(pct.clamp(0.0, 100.0))
        }
    }

    pub fn get(self) -> f32 {
        self.0
    }
}

impl TryFrom<f32> for CpuPct {
    type Error = ProtoError;
    fn try_from(v: f32) -> Result<Self, Self::Error> {
        Self::new(v)
    }
}

impl From<CpuPct> for f32 {
    fn from(v: CpuPct) -> Self {
        v.0
    }
}
