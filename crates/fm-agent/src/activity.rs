//! Người dùng có đang thao tác trên máy không, đọc từ systemd-logind qua
//! `loginctl` (tiến trình con với tham số cố định, chỉ đọc).
//!
//! Chỉ tính phiên lớp `user` (desktop, tty, ssh) chưa đóng. Một phiên coi là
//! rảnh khi logind báo `IdleHint=yes` (GNOME đặt sau thời gian "Blank screen";
//! phiên tty/ssh do logind tự tính theo lần gõ phím cuối) hoặc màn hình đang
//! khóa (`LockedHint=yes`). Máy chỉ rảnh khi mọi phiên đều rảnh; thời gian
//! rảnh là của phiên rảnh ngắn nhất.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, bail};
use fm_proto::UserActivity;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Chu kỳ đọc logind.
pub const SAMPLE_PERIOD: Duration = Duration::from_secs(30);
const LOGINCTL: &str = "/usr/bin/loginctl";
const LOGINCTL_TIMEOUT: Duration = Duration::from_secs(10);
/// Các thuộc tính cần của mỗi phiên.
const PROPERTIES: [&str; 6] = [
    "Id",
    "Class",
    "State",
    "IdleHint",
    "IdleSinceHint",
    "LockedHint",
];

/// Một phiên logind, chỉ các trường cần.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Session {
    pub id: String,
    pub class: String,
    pub state: String,
    pub idle: bool,
    /// Unix micro giây (đồng hồ thực) lúc phiên bắt đầu rảnh; 0 nếu không có.
    pub idle_since_us: u64,
    pub locked: bool,
}

/// Danh sách phiên hiện tại; bản giả dùng trong test.
pub trait SessionSource: Send + Sync + 'static {
    fn sessions(&self) -> impl Future<Output = anyhow::Result<Vec<Session>>> + Send;
}

/// Đọc từ `loginctl list-sessions` rồi `loginctl show-session`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Loginctl;

async fn loginctl(args: &[&str]) -> anyhow::Result<String> {
    let child = tokio::process::Command::new(LOGINCTL)
        .args(args)
        .env("LC_ALL", "C")
        .env("SYSTEMD_PAGER", "")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn();
    let child = match child {
        Ok(c) => c,
        Err(err) if err.kind() == io::ErrorKind::NotFound => bail!("{LOGINCTL} is not installed"),
        Err(err) => return Err(err).context("run loginctl"),
    };
    let out = tokio::time::timeout(LOGINCTL_TIMEOUT, child.wait_with_output())
        .await
        .context("loginctl timed out")??;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("loginctl failed ({}): {}", out.status, stderr.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

impl SessionSource for Loginctl {
    async fn sessions(&self) -> anyhow::Result<Vec<Session>> {
        let list = loginctl(&["list-sessions", "--no-legend", "--no-pager"]).await?;
        let ids = session_ids(&list);
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut args: Vec<String> = vec!["show-session".into(), "--no-pager".into()];
        for p in PROPERTIES {
            args.push("-p".into());
            args.push(p.into());
        }
        args.push("--".into());
        args.extend(ids);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        Ok(parse_show_session(&loginctl(&refs).await?))
    }
}

/// Mã phiên ở cột đầu của `loginctl list-sessions --no-legend`. Chỉ nhận mã
/// gồm chữ và số, để không bao giờ đưa chuỗi lạ làm tham số.
pub fn session_ids(list: &str) -> Vec<String> {
    list.lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|id| id.len() <= 32 && id.chars().all(|c| c.is_ascii_alphanumeric()))
        .map(str::to_owned)
        .collect()
}

/// Các khối `Key=Value` của `loginctl show-session`, cách nhau bằng dòng trống.
pub fn parse_show_session(text: &str) -> Vec<Session> {
    let mut out = Vec::new();
    let mut cur: Option<Session> = None;
    for line in text.lines().map(str::trim) {
        if line.is_empty() {
            out.extend(cur.take());
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let s = cur.get_or_insert_with(Session::default);
        match key {
            "Id" => s.id = value.to_owned(),
            "Class" => s.class = value.to_owned(),
            "State" => s.state = value.to_owned(),
            "IdleHint" => s.idle = value == "yes",
            "IdleSinceHint" => s.idle_since_us = value.parse().unwrap_or(0),
            "LockedHint" => s.locked = value == "yes",
            _ => {}
        }
    }
    out.extend(cur);
    out
}

/// Gộp các phiên thành [`UserActivity`]. Nhớ lúc mỗi phiên bắt đầu khóa màn
/// hình (logind không ghi), để tính thời gian rảnh của phiên khóa mà chưa
/// `IdleHint`.
#[derive(Debug, Default)]
pub struct Tracker {
    /// Mã phiên → Unix giây lúc agent thấy phiên bị khóa lần đầu.
    locked_since: HashMap<String, i64>,
}

impl Tracker {
    pub fn update(&mut self, sessions: &[Session], now: i64) -> UserActivity {
        let users: Vec<&Session> = sessions
            .iter()
            .filter(|s| s.class == "user" && s.state != "closing")
            .collect();
        self.locked_since
            .retain(|id, _| users.iter().any(|s| s.locked && &s.id == id));
        if users.is_empty() {
            return UserActivity::NoSession;
        }
        let mut min_idle: Option<u64> = None;
        for s in users {
            let idle_since = s
                .idle
                .then(|| i64::try_from(s.idle_since_us / 1_000_000).unwrap_or(0))
                .filter(|t| *t > 0 && *t <= now);
            let locked_since = s
                .locked
                .then(|| *self.locked_since.entry(s.id.clone()).or_insert(now));
            // Rảnh từ mốc sớm nhất trong hai mốc.
            let since = match (idle_since, locked_since) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) | (None, Some(a)) => a,
                (None, None) => return UserActivity::Active,
            };
            let idle = u64::try_from(now - since).unwrap_or(0);
            min_idle = Some(min_idle.map_or(idle, |m| m.min(idle)));
        }
        UserActivity::Idle {
            idle_s: min_idle.unwrap_or(0),
        }
    }
}

/// Đọc logind mỗi [`SAMPLE_PERIOD`] trong task riêng. Giá trị `None` khi chưa
/// đọc được (ví dụ máy không có systemd-logind): heartbeat bỏ trường này.
pub fn spawn_sampler<S: SessionSource>(
    source: S,
) -> (watch::Receiver<Option<UserActivity>>, JoinHandle<()>) {
    let (tx, rx) = watch::channel(None);
    let task = tokio::spawn(async move {
        let mut tracker = Tracker::default();
        let mut ticker = tokio::time::interval(SAMPLE_PERIOD);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut warned = false;
        loop {
            ticker.tick().await;
            let value = match source.sessions().await {
                Ok(sessions) => {
                    warned = false;
                    Some(tracker.update(&sessions, crate::unix_now()))
                }
                Err(err) => {
                    if !warned {
                        tracing::warn!(error = %err, "cannot read user activity from logind");
                        warned = true;
                    }
                    None
                }
            };
            if tx.send(value).is_err() {
                return;
            }
        }
    });
    (rx, task)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "\
      2 1000 hung seat0 1234 user  tty2 no  -
     c1  120 gdm  seat0  900 greeter tty1 no -
  ../bad 0 x
";

    const SHOW: &str = "\
Id=2
Class=user
State=active
IdleHint=yes
IdleSinceHint=1797206400000000
LockedHint=no

Id=c1
Class=greeter
State=online
IdleHint=no
IdleSinceHint=0
LockedHint=no
";

    #[test]
    fn reads_session_ids() {
        assert_eq!(session_ids(LIST), ["2", "c1"]);
        assert!(session_ids("").is_empty());
    }

    #[test]
    fn parses_show_session_blocks() {
        let s = parse_show_session(SHOW);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].id, "2");
        assert_eq!(s[0].class, "user");
        assert!(s[0].idle);
        assert_eq!(s[0].idle_since_us, 1_797_206_400_000_000);
        assert!(!s[0].locked);
        assert_eq!(s[1].class, "greeter");
    }

    fn user(id: &str, idle_since: Option<i64>, locked: bool) -> Session {
        Session {
            id: id.into(),
            class: "user".into(),
            state: "active".into(),
            idle: idle_since.is_some(),
            idle_since_us: idle_since.map_or(0, |t| u64::try_from(t).unwrap() * 1_000_000),
            locked,
        }
    }

    #[test]
    fn no_user_session_means_nobody() {
        let mut t = Tracker::default();
        assert_eq!(t.update(&[], 100), UserActivity::NoSession);
        let greeter = Session {
            class: "greeter".into(),
            ..user("c1", None, false)
        };
        let closing = Session {
            state: "closing".into(),
            ..user("3", None, false)
        };
        assert_eq!(t.update(&[greeter, closing], 100), UserActivity::NoSession);
    }

    #[test]
    fn idle_is_the_shortest_idle_session() {
        let mut t = Tracker::default();
        let now = 10_000;
        assert_eq!(
            t.update(&[user("2", Some(now - 900), false)], now),
            UserActivity::Idle { idle_s: 900 }
        );
        assert_eq!(
            t.update(
                &[
                    user("2", Some(now - 900), false),
                    user("5", Some(now - 60), false)
                ],
                now
            ),
            UserActivity::Idle { idle_s: 60 }
        );
        // Một phiên đang dùng là đủ để máy không rảnh.
        assert_eq!(
            t.update(
                &[user("2", Some(now - 900), false), user("5", None, false)],
                now
            ),
            UserActivity::Active
        );
    }

    #[test]
    fn locked_screen_counts_from_when_it_was_first_seen() {
        let mut t = Tracker::default();
        let locked = [user("2", None, true)];
        assert_eq!(t.update(&locked, 1000), UserActivity::Idle { idle_s: 0 });
        assert_eq!(t.update(&locked, 1600), UserActivity::Idle { idle_s: 600 });
        // IdleHint sớm hơn lúc khóa thì lấy mốc đó.
        assert_eq!(
            t.update(&[user("2", Some(400), true)], 1600),
            UserActivity::Idle { idle_s: 1200 }
        );
        // Mở khóa rồi khóa lại: đếm lại từ đầu.
        assert_eq!(
            t.update(&[user("2", None, false)], 1700),
            UserActivity::Active
        );
        assert_eq!(t.update(&locked, 1800), UserActivity::Idle { idle_s: 0 });
    }

    #[test]
    fn idle_hint_in_the_future_is_ignored() {
        let mut t = Tracker::default();
        assert_eq!(
            t.update(&[user("2", Some(5000), false)], 1000),
            UserActivity::Active
        );
    }
}
