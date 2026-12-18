//! Máy có đang rảnh không: server giữ trong RAM các heartbeat gần đây của mỗi
//! máy online (tải CPU, người dùng có thao tác không) để chính sách tự cập
//! nhật hỏi "đã rảnh suốt N phút chưa".
//!
//! Chỉ tính các heartbeat của phiên kết nối hiện tại: máy nối lại thì đếm lại
//! từ đầu, vì không biết máy đã làm gì lúc mất kết nối.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use fm_proto::{Heartbeat, UserActivity};

/// Thời gian rảnh dài nhất một chính sách được đòi (phút).
pub const MAX_IDLE_MIN: i64 = 120;
/// Giữ heartbeat lâu hơn [`MAX_IDLE_MIN`] một chút để luôn có mẫu ở đầu cửa sổ.
const KEEP_S: i64 = MAX_IDLE_MIN * 60 + 5 * 60;
/// Giới hạn số mẫu mỗi máy (heartbeat 5 giây suốt [`KEEP_S`]).
const MAX_SAMPLES: usize = (KEEP_S / 5) as usize;
/// Heartbeat cuối cũ hơn chừng này thì không dùng (máy sắp bị coi là offline).
pub const FRESH_S: i64 = 90;

/// Người dùng trên máy theo một heartbeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserState {
    /// Không ai đăng nhập.
    Nobody,
    /// Mọi phiên rảnh hoặc khóa màn hình, ít nhất chừng này giây.
    Idle(u64),
    /// Có người đang thao tác, hoặc agent cũ báo có người đăng nhập mà không
    /// cho biết họ có thao tác không.
    Busy,
}

impl UserState {
    pub fn from_heartbeat(hb: &Heartbeat) -> Self {
        match hb.user_activity {
            Some(UserActivity::NoSession) => Self::Nobody,
            Some(UserActivity::Idle { idle_s }) => Self::Idle(idle_s),
            Some(UserActivity::Active) => Self::Busy,
            // Agent cũ: chỉ biết có ai đăng nhập không.
            None if hb.logged_users.is_empty() => Self::Nobody,
            None => Self::Busy,
        }
    }
}

/// Một heartbeat, chỉ phần cần để xét rảnh.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sample {
    /// Unix giây lúc server nhận.
    pub at: i64,
    pub cpu_pct: f32,
    pub user: UserState,
}

/// Điều kiện rảnh của một chính sách.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Thresholds {
    pub idle_min: i64,
    /// CPU phải dưới mức này (%) ở mọi heartbeat trong cửa sổ.
    pub cpu_max: f32,
}

/// Các mẫu (cũ trước) có cho thấy máy đã rảnh suốt `t.idle_min` phút tính tới
/// `now` không: heartbeat cuối còn mới, người dùng không thao tác đủ lâu (hoặc
/// không ai đăng nhập), có mẫu từ trước đầu cửa sổ, và mọi mẫu trong cửa sổ có
/// CPU dưới ngưỡng.
pub fn idle_enough(samples: &VecDeque<Sample>, now: i64, t: Thresholds) -> bool {
    let window = t.idle_min * 60;
    let (Some(first), Some(last)) = (samples.front(), samples.back()) else {
        return false;
    };
    if now - last.at > FRESH_S {
        return false;
    }
    let user_ok = match last.user {
        UserState::Nobody => true,
        UserState::Idle(s) => {
            i64::try_from(s)
                .unwrap_or(i64::MAX)
                .saturating_add(now - last.at)
                >= window
        }
        UserState::Busy => false,
    };
    let start = now - window;
    user_ok
        && first.at <= start
        && samples
            .iter()
            .filter(|s| s.at > start)
            .all(|s| s.cpu_pct < t.cpu_max)
}

/// Heartbeat gần đây của mọi máy online. Rẻ để clone (chung một bảng).
#[derive(Debug, Clone, Default)]
pub struct ActivityLog {
    inner: Arc<Mutex<HashMap<i64, VecDeque<Sample>>>>,
}

impl ActivityLog {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<i64, VecDeque<Sample>>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Máy vừa online hoặc offline: bỏ mọi mẫu cũ.
    pub fn reset(&self, machine_id: i64) {
        self.lock().remove(&machine_id);
    }

    pub fn record(&self, machine_id: i64, sample: Sample) {
        let mut map = self.lock();
        let q = map.entry(machine_id).or_default();
        q.push_back(sample);
        while q
            .front()
            .is_some_and(|s| sample.at - s.at > KEEP_S || q.len() > MAX_SAMPLES)
        {
            q.pop_front();
        }
    }

    pub fn is_idle(&self, machine_id: i64, now: i64, t: Thresholds) -> bool {
        self.lock()
            .get(&machine_id)
            .is_some_and(|q| idle_enough(q, now, t))
    }

    /// Số phút máy đã rảnh liên tục theo ngưỡng CPU `cpu_max` (tính tới
    /// heartbeat cuối), để hiển thị; `None` nếu đang bận hoặc không có mẫu.
    pub fn idle_for_min(&self, machine_id: i64, now: i64, cpu_max: f32) -> Option<i64> {
        let map = self.lock();
        let q = map.get(&machine_id)?;
        let last = q.back()?;
        if now - last.at > FRESH_S {
            return None;
        }
        let user_s = match last.user {
            UserState::Nobody => i64::MAX,
            UserState::Idle(s) => i64::try_from(s).unwrap_or(i64::MAX),
            UserState::Busy => return None,
        };
        // Mẫu sớm nhất của chuỗi CPU thấp liên tục kết thúc ở mẫu cuối.
        let mut since = None;
        for s in q.iter().rev() {
            if s.cpu_pct >= cpu_max {
                break;
            }
            since = Some(s.at);
        }
        let cpu_s = now - since?;
        Some(cpu_s.min(user_s.saturating_add(now - last.at)) / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Thresholds = Thresholds {
        idle_min: 15,
        cpu_max: 30.0,
    };

    fn samples(from: i64, to: i64, cpu: f32, user: UserState) -> VecDeque<Sample> {
        (from..=to)
            .step_by(30)
            .map(|at| Sample {
                at,
                cpu_pct: cpu,
                user,
            })
            .collect()
    }

    #[test]
    fn needs_a_full_window_of_low_cpu() {
        let now = 10_000;
        let q = samples(now - 15 * 60, now, 5.0, UserState::Nobody);
        assert!(idle_enough(&q, now, T));
        // Mới online 14 phút.
        let q = samples(now - 14 * 60, now, 5.0, UserState::Nobody);
        assert!(!idle_enough(&q, now, T));
        // Một heartbeat CPU cao trong cửa sổ.
        let mut q = samples(now - 20 * 60, now, 5.0, UserState::Nobody);
        q[30].cpu_pct = 30.0;
        assert!(!idle_enough(&q, now, T));
        // CPU cao trước cửa sổ thì không sao.
        q[0].cpu_pct = 95.0;
        q[30].cpu_pct = 5.0;
        assert!(idle_enough(&q, now, T));
    }

    #[test]
    fn user_must_be_away_long_enough() {
        let now = 10_000;
        let q = samples(now - 20 * 60, now, 5.0, UserState::Idle(15 * 60));
        assert!(idle_enough(&q, now, T));
        let q = samples(now - 20 * 60, now, 5.0, UserState::Idle(14 * 60));
        assert!(!idle_enough(&q, now, T));
        let q = samples(now - 20 * 60, now, 5.0, UserState::Busy);
        assert!(!idle_enough(&q, now, T));
        // Heartbeat cuối cách 20 giây: cộng vào thời gian rảnh.
        let q = samples(now - 20 * 60, now - 20, 5.0, UserState::Idle(15 * 60 - 20));
        assert!(idle_enough(&q, now, T));
    }

    #[test]
    fn stale_or_empty_log_is_not_idle() {
        let now = 10_000;
        assert!(!idle_enough(&VecDeque::new(), now, T));
        let q = samples(now - 30 * 60, now - 91, 5.0, UserState::Nobody);
        assert!(!idle_enough(&q, now, T));
    }

    #[test]
    fn old_agents_fall_back_to_logged_users() {
        let mut hb = fm_proto::Heartbeat {
            cpu_pct: fm_proto::CpuPct::clamped(1.0),
            mem_used: 0,
            mem_total: 0,
            disks: vec![],
            uptime_s: 0,
            ips: vec![],
            logged_users: vec![],
            user_activity: None,
            top_procs: None,
        };
        assert_eq!(UserState::from_heartbeat(&hb), UserState::Nobody);
        hb.logged_users.push("hung".into());
        assert_eq!(UserState::from_heartbeat(&hb), UserState::Busy);
        hb.user_activity = Some(UserActivity::Idle { idle_s: 60 });
        assert_eq!(UserState::from_heartbeat(&hb), UserState::Idle(60));
    }

    #[test]
    fn log_prunes_and_resets() {
        let log = ActivityLog::default();
        for at in (0..=10_000).step_by(30) {
            log.record(
                1,
                Sample {
                    at,
                    cpu_pct: 2.0,
                    user: UserState::Nobody,
                },
            );
        }
        let len = log.lock()[&1].len();
        assert!(len <= (KEEP_S / 30 + 1) as usize, "{len}");
        assert!(log.is_idle(1, 10_000, T));
        assert!(log.is_idle(
            1,
            10_000,
            Thresholds {
                idle_min: MAX_IDLE_MIN,
                cpu_max: 30.0
            }
        ));
        assert_eq!(log.idle_for_min(1, 10_000, 30.0), Some(KEEP_S / 60));
        log.reset(1);
        assert!(!log.is_idle(1, 10_000, T));
        assert_eq!(log.idle_for_min(1, 10_000, 30.0), None);
    }

    #[test]
    fn idle_minutes_for_display() {
        let log = ActivityLog::default();
        let now = 10_000;
        for s in samples(now - 30 * 60, now, 50.0, UserState::Idle(3600)) {
            log.record(1, s);
        }
        assert_eq!(log.idle_for_min(1, now, 30.0), None, "CPU too high");
        for s in samples(now + 30, now + 10 * 60, 1.0, UserState::Idle(7200)) {
            log.record(1, s);
        }
        assert_eq!(log.idle_for_min(1, now + 10 * 60, 30.0), Some(9));
    }
}
