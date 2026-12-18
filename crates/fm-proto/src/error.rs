use thiserror::Error;

use crate::agent::TOP_PROCS_MAX;
use crate::bounded::{
    DELAY_MIN_MAX, HEARTBEAT_INTERVAL_MAX_S, HEARTBEAT_INTERVAL_MIN_S, LOG_MAX_BYTES,
    NOTIFY_MESSAGE_MAX_BYTES,
};

/// Lỗi khi một giá trị nhận từ mạng nằm ngoài phạm vi cho phép.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtoError {
    #[error("delay_min {0} is out of range 0..={DELAY_MIN_MAX}")]
    DelayOutOfRange(u8),

    #[error("log is {0} bytes, limit is {LOG_MAX_BYTES}")]
    LogTooLong(usize),

    #[error("message is {0} bytes, limit is {NOTIFY_MESSAGE_MAX_BYTES}")]
    MessageTooLong(usize),

    #[error("message contains a control character")]
    MessageControlChar,

    #[error(
        "heartbeat_interval_s {0} is out of range {HEARTBEAT_INTERVAL_MIN_S}..={HEARTBEAT_INTERVAL_MAX_S}"
    )]
    IntervalOutOfRange(u32),

    #[error("cpu_pct must be a finite number in 0..=100")]
    CpuPctOutOfRange,

    #[error("process entry has an empty, too long or malformed field")]
    InvalidProcess,

    #[error("top_procs has {0} entries, limit is {TOP_PROCS_MAX}")]
    TooManyProcesses(usize),

    #[error("enroll token is malformed")]
    InvalidToken,

    #[error("fingerprint must be 64 hex characters")]
    InvalidFingerprint,

    #[error("hostname must be 1-253 characters of [A-Za-z0-9._-]")]
    InvalidHostname,

    #[error("inventory hash must be 64 hex characters")]
    InvalidInventoryHash,
}
