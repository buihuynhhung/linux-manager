//! Người đang đăng nhập, đọc từ `/var/run/utmp` (không gọi tiến trình con).
//!
//! Bố cục `struct utmp` của glibc trên x86_64 và aarch64: mỗi bản ghi 384 byte,
//! `ut_type` (i16) ở offset 0, `ut_user` (32 byte, kết thúc bằng NUL) ở offset 44.

const RECORD_LEN: usize = 384;
const USER_PROCESS: i16 = 7;
const USER_OFFSET: usize = 44;
const USER_LEN: usize = 32;

#[cfg(target_os = "linux")]
const UTMP_PATH: &str = "/var/run/utmp";

/// Tên người dùng có phiên đăng nhập, đã sắp xếp và bỏ trùng.
pub fn logged_users() -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        match std::fs::read(UTMP_PATH) {
            Ok(data) => parse_utmp(&data),
            Err(err) => {
                tracing::debug!(error = %err, "cannot read {UTMP_PATH}");
                Vec::new()
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

/// Lấy tên người dùng từ các bản ghi `USER_PROCESS`; bỏ qua phần lẻ cuối file.
pub fn parse_utmp(data: &[u8]) -> Vec<String> {
    let (records, _) = data.as_chunks::<RECORD_LEN>();
    let mut users: Vec<String> = records
        .iter()
        .filter(|r| i16::from_ne_bytes([r[0], r[1]]) == USER_PROCESS)
        .filter_map(|r| {
            let raw = &r[USER_OFFSET..USER_OFFSET + USER_LEN];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(USER_LEN);
            let name = std::str::from_utf8(&raw[..end]).ok()?;
            let valid = !name.is_empty() && !name.chars().any(char::is_control);
            valid.then(|| name.to_owned())
        })
        .collect();
    users.sort();
    users.dedup();
    users
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: i16, user: &str) -> Vec<u8> {
        let mut r = vec![0u8; RECORD_LEN];
        r[..2].copy_from_slice(&kind.to_ne_bytes());
        r[USER_OFFSET..USER_OFFSET + user.len()].copy_from_slice(user.as_bytes());
        r
    }

    #[test]
    fn keeps_only_user_processes() {
        let mut data = Vec::new();
        data.extend(record(2, "reboot")); // BOOT_TIME
        data.extend(record(USER_PROCESS, "hung"));
        data.extend(record(6, "LOGIN")); // LOGIN_PROCESS
        data.extend(record(USER_PROCESS, "an"));
        data.extend(record(USER_PROCESS, "hung")); // tty khác, cùng người
        data.extend(record(8, "old")); // DEAD_PROCESS
        assert_eq!(parse_utmp(&data), ["an", "hung"]);
    }

    #[test]
    fn handles_full_width_names_and_garbage() {
        let mut data = Vec::new();
        data.extend(record(USER_PROCESS, &"x".repeat(USER_LEN))); // không có NUL
        data.extend(record(USER_PROCESS, "")); // rỗng
        let mut bad = record(USER_PROCESS, "ab");
        bad[USER_OFFSET] = 0xff; // không phải UTF-8
        data.extend(bad);
        data.extend(record(USER_PROCESS, "a\u{1b}b")); // ký tự điều khiển
        data.extend([1, 2, 3]); // phần lẻ cuối file
        assert_eq!(parse_utmp(&data), ["x".repeat(USER_LEN)]);
        assert!(parse_utmp(&[]).is_empty());
    }
}
