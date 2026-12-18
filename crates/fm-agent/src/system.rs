//! Mọi tác động lên hệ thống thật (apt, dpkg, snap, systemctl, notify-send) đi
//! qua trait [`System`], để test bằng bản giả mà không bao giờ chạy lệnh thật.
//!
//! Chỉ chạy được các chương trình có tên cố định trong [`Prog`]; tham số do
//! code agent dựng, không có đường nào đưa lệnh tùy ý từ server vào đây.

use std::fmt;
use std::future::Future;
use std::io;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

/// Các chương trình agent được phép chạy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prog {
    AptGet,
    Dpkg,
    UnattendedUpgrade,
    Snap,
    Systemctl,
    /// `runuser -u <user> -- notify-send …`: gửi thông báo vào phiên desktop.
    Runuser,
}

impl Prog {
    pub fn path(self) -> &'static str {
        match self {
            Self::AptGet => "/usr/bin/apt-get",
            Self::Dpkg => "/usr/bin/dpkg",
            Self::UnattendedUpgrade => "/usr/bin/unattended-upgrade",
            Self::Snap => "/usr/bin/snap",
            Self::Systemctl => "/usr/bin/systemctl",
            Self::Runuser => "/usr/sbin/runuser",
        }
    }
}

/// Một lần chạy chương trình: không qua shell, mỗi tham số một phần tử.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub prog: Prog,
    pub args: Vec<String>,
    /// Biến môi trường thêm vào (ngoài `LC_ALL=C` luôn có).
    pub env: Vec<(&'static str, String)>,
    pub timeout: Duration,
    /// Chạy qua `nice -n 19 ionice -c 3` (CPU và đĩa ưu tiên thấp nhất); các
    /// tiến trình con (dpkg, postinst) kế thừa độ ưu tiên này.
    pub low_priority: bool,
}

/// Tiền tố của lần chạy ưu tiên thấp; hai chương trình có đường dẫn cố định.
pub const LOW_PRIORITY_PREFIX: [&str; 7] = [
    "/usr/bin/nice",
    "-n",
    "19",
    "/usr/bin/ionice",
    "-c",
    "3",
    "--",
];

impl Run {
    pub fn new(prog: Prog, args: &[&str], timeout: Duration) -> Self {
        Self {
            prog,
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            env: Vec::new(),
            timeout,
            low_priority: false,
        }
    }

    pub fn low_priority(mut self, on: bool) -> Self {
        self.low_priority = on;
        self
    }

    pub fn env(mut self, key: &'static str, value: impl Into<String>) -> Self {
        self.env.push((key, value.into()));
        self
    }
}

impl fmt::Display for Run {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.low_priority {
            for p in LOW_PRIORITY_PREFIX {
                write!(f, "{p} ")?;
            }
        }
        f.write_str(self.prog.path())?;
        for a in &self.args {
            write!(f, " {a}")?;
        }
        Ok(())
    }
}

/// Kết quả một lần chạy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// Mã thoát; `None` nếu bị giết (tín hiệu hoặc quá thời gian).
    pub code: Option<i32>,
    /// stdout rồi stderr.
    pub text: String,
}

impl Output {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("{0} is not installed")]
    NotFound(&'static str),
    #[error("{0}")]
    Other(String),
}

/// Người có phiên desktop đang mở (có D-Bus phiên ở `/run/user/<uid>/bus`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopUser {
    pub name: String,
    pub uid: u32,
}

pub trait System: Send + Sync + 'static {
    fn run(&self, run: &Run) -> impl Future<Output = Result<Output, RunError>> + Send;
    /// Có tiến trình nào (apt, unattended-upgrades…) đang giữ khóa dpkg/apt.
    fn dpkg_locked(&self) -> bool;
    /// Lần cài trước bị ngắt (`/var/lib/dpkg/updates` còn file): cần
    /// `dpkg --configure -a`.
    fn dpkg_interrupted(&self) -> bool;
    fn desktop_users(&self) -> Vec<DesktopUser>;
}

impl<T: System> System for std::sync::Arc<T> {
    fn run(&self, run: &Run) -> impl Future<Output = Result<Output, RunError>> + Send {
        (**self).run(run)
    }
    fn dpkg_locked(&self) -> bool {
        (**self).dpkg_locked()
    }
    fn dpkg_interrupted(&self) -> bool {
        (**self).dpkg_interrupted()
    }
    fn desktop_users(&self) -> Vec<DesktopUser> {
        (**self).desktop_users()
    }
}

/// Bản thật, chạy trên máy.
#[derive(Debug, Default, Clone, Copy)]
pub struct HostSystem;

/// Khóa apt/dpkg dùng `fcntl` (POSIX lock), xem được trong `/proc/locks`.
const DPKG_LOCKS: [&str; 4] = [
    "/var/lib/dpkg/lock-frontend",
    "/var/lib/dpkg/lock",
    "/var/lib/apt/lists/lock",
    "/var/cache/apt/archives/lock",
];

impl System for HostSystem {
    async fn run(&self, run: &Run) -> Result<Output, RunError> {
        let mut cmd = if run.low_priority {
            let (first, rest) = LOW_PRIORITY_PREFIX.split_at(1);
            let mut c = tokio::process::Command::new(first[0]);
            c.args(rest).arg(run.prog.path());
            c
        } else {
            tokio::process::Command::new(run.prog.path())
        };
        cmd.args(&run.args)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for (k, v) in &run.env {
            cmd.env(k, v);
        }
        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(RunError::NotFound(run.prog.path()));
            }
            Err(e) => return Err(RunError::Other(format!("start {}: {e}", run.prog.path()))),
        };
        match tokio::time::timeout(run.timeout, child.wait_with_output()).await {
            // Hết giờ: future bị hủy, kill_on_drop giết tiến trình.
            Err(_) => Ok(Output {
                code: None,
                text: format!("timed out after {} s\n", run.timeout.as_secs()),
            }),
            Ok(Err(e)) => Err(RunError::Other(format!("wait {}: {e}", run.prog.path()))),
            Ok(Ok(out)) => {
                let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
                text.push_str(&String::from_utf8_lossy(&out.stderr));
                Ok(Output {
                    code: out.status.code(),
                    text,
                })
            }
        }
    }

    fn dpkg_locked(&self) -> bool {
        let Ok(locks) = std::fs::read_to_string("/proc/locks") else {
            return false;
        };
        DPKG_LOCKS.iter().any(|p| match file_id(Path::new(p)) {
            Some(id) => lock_held(&locks, id),
            None => false,
        })
    }

    fn dpkg_interrupted(&self) -> bool {
        std::fs::read_dir("/var/lib/dpkg/updates")
            .map(|mut d| d.next().is_some())
            .unwrap_or(false)
    }

    fn desktop_users(&self) -> Vec<DesktopUser> {
        let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        crate::users::logged_users()
            .into_iter()
            .filter_map(|name| {
                let uid = passwd_uid(&passwd, &name)?;
                Path::new(&format!("/run/user/{uid}/bus"))
                    .exists()
                    .then_some(DesktopUser { name, uid })
            })
            .collect()
    }
}

/// (major, minor, inode) của một file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    pub major: u64,
    pub minor: u64,
    pub inode: u64,
}

#[cfg(unix)]
fn file_id(path: &Path) -> Option<FileId> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    let dev = m.dev();
    // Cách mã hóa dev_t của glibc (gnu_dev_major/minor).
    Some(FileId {
        major: ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff),
        minor: (dev & 0xff) | ((dev >> 12) & !0xff),
        inode: m.ino(),
    })
}

#[cfg(not(unix))]
fn file_id(_path: &Path) -> Option<FileId> {
    None
}

/// `/proc/locks` có khóa đang giữ trên file `id` không. Mỗi dòng dạng
/// `1: POSIX  ADVISORY  WRITE 1234 08:02:1311209 0 EOF`; dòng `->` là tiến trình
/// đang chờ khóa, không phải đang giữ.
pub fn lock_held(proc_locks: &str, id: FileId) -> bool {
    proc_locks.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.get(1) == Some(&"->") {
            return false;
        }
        let Some(dev_ino) = fields.get(5) else {
            return false;
        };
        let mut parts = dev_ino.split(':');
        let (Some(maj), Some(min), Some(ino), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        u64::from_str_radix(maj, 16) == Ok(id.major)
            && u64::from_str_radix(min, 16) == Ok(id.minor)
            && ino.parse::<u64>() == Ok(id.inode)
    })
}

/// uid của `user` trong nội dung `/etc/passwd`.
pub fn passwd_uid(passwd: &str, user: &str) -> Option<u32> {
    passwd.lines().find_map(|line| {
        let mut f = line.split(':');
        (f.next()? == user).then_some(())?;
        f.nth(1)?.parse().ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCKS: &str = "\
1: POSIX  ADVISORY  WRITE 4242 08:02:1311209 0 EOF
1: -> POSIX  ADVISORY  WRITE 4343 08:02:999 0 EOF
2: FLOCK  ADVISORY  WRITE 812 00:1a:77 0 EOF
";

    #[test]
    fn finds_held_locks_by_device_and_inode() {
        let id = |major, minor, inode| FileId {
            major,
            minor,
            inode,
        };
        assert!(lock_held(LOCKS, id(8, 2, 1_311_209)));
        assert!(lock_held(LOCKS, id(0, 0x1a, 77)));
        assert!(!lock_held(LOCKS, id(8, 2, 999)), "waiter, not holder");
        assert!(!lock_held(LOCKS, id(8, 3, 1_311_209)), "other device");
        assert!(!lock_held("", id(8, 2, 1_311_209)));
    }

    #[test]
    fn reads_uid_from_passwd() {
        let passwd =
            "root:x:0:0:root:/root:/bin/bash\nhung:x:1000:1000:Hung,,,:/home/hung:/bin/bash\nbad\n";
        assert_eq!(passwd_uid(passwd, "hung"), Some(1000));
        assert_eq!(passwd_uid(passwd, "root"), Some(0));
        assert_eq!(passwd_uid(passwd, "hun"), None);
        assert_eq!(passwd_uid(passwd, "bad"), None);
    }

    #[test]
    fn display_shows_the_command_line() {
        let r = Run::new(Prog::AptGet, &["-y", "update"], Duration::from_secs(1));
        assert_eq!(r.to_string(), "/usr/bin/apt-get -y update");
        let r = r.low_priority(true);
        assert_eq!(
            r.to_string(),
            "/usr/bin/nice -n 19 /usr/bin/ionice -c 3 -- /usr/bin/apt-get -y update"
        );
    }
}
