//! Đăng nhập trang quản lý: mật khẩu argon2id, TOTP (RFC 6238, mỗi mã dùng một
//! lần), token session và tài khoản admin đầu tiên.
//!
//! Không ghi log mật khẩu, TOTP secret hay token session. Ngoại lệ duy nhất là
//! mật khẩu tạm của admin đầu tiên, in một lần lúc tạo (DESIGN.md); lần đăng
//! nhập đầu bắt đổi mật khẩu đó.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::Context;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Argon2, Params};
use qrcodegen::{QrCode, QrCodeEcc};
use sqlx::SqlitePool;
use totp_rs::{Algorithm, Secret, Totp};

use crate::audit::{self, Actor};
use crate::pki::random_bytes;

/// Session đầy đủ hết hạn sau 8 giờ (tính từ lúc đăng nhập).
pub const SESSION_TTL_SECS: i64 = 8 * 60 * 60;
/// Session chờ mã TOTP hoặc chờ thiết lập lần đầu.
pub const PENDING_TTL_SECS: i64 = 10 * 60;
/// Nhập sai mã TOTP quá số lần này thì phải nhập lại mật khẩu.
pub const MAX_TOTP_ATTEMPTS: i64 = 5;
/// Độ dài mật khẩu tối thiểu.
pub const MIN_PASSWORD_LEN: usize = 12;
/// Tên hiện trong ứng dụng xác thực.
pub const TOTP_ISSUER: &str = "fleet-manager";

const TOTP_STEP: u64 = 30;
/// Chấp nhận lệch một bước (±30 giây) giữa đồng hồ điện thoại và server.
const TOTP_SKEW: u16 = 1;

/// Băm và kiểm tra mật khẩu. Tham số mặc định theo khuyến nghị OWASP cho
/// argon2id (19 MiB, 2 vòng); test dùng tham số nhẹ để chạy nhanh.
#[derive(Clone, Default)]
pub struct PasswordHashing {
    params: Params,
}

impl std::fmt::Debug for PasswordHashing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordHashing").finish_non_exhaustive()
    }
}

impl PasswordHashing {
    /// Tham số rất nhẹ, chỉ dùng trong test.
    pub fn insecure_fast_for_tests() -> anyhow::Result<Self> {
        Ok(Self {
            params: Params::new(256, 1, 1, None)
                .map_err(|e| anyhow::anyhow!("argon2 params: {e}"))?,
        })
    }

    fn argon2(&self) -> Argon2<'static> {
        Argon2::from(self.params.clone())
    }

    /// Chuỗi PHC `$argon2id$...`. Tốn CPU: gọi trong `spawn_blocking`.
    pub fn hash(&self, password: &str) -> anyhow::Result<String> {
        let salt = random_bytes::<16>()?;
        let hash = self
            .argon2()
            .hash_password_with_salt(password.as_bytes(), &salt)
            .map_err(|e| anyhow::anyhow!("hash password: {e}"))?;
        Ok(hash.to_string())
    }

    /// Kiểm tra mật khẩu với chuỗi PHC đã lưu (tham số lấy từ chính chuỗi đó).
    pub fn verify(&self, password: &str, phc: &str) -> bool {
        self.argon2()
            .verify_password(password.as_bytes(), phc)
            .is_ok()
    }

    /// Băm trên luồng riêng để không chặn runtime.
    pub async fn hash_async(&self, password: String) -> anyhow::Result<String> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.hash(&password)).await?
    }

    /// Kiểm tra trên luồng riêng. `phc = None` (không có tài khoản) vẫn tốn
    /// thời gian như kiểm tra thật, để không lộ tài khoản nào tồn tại.
    pub async fn verify_async(&self, password: String, phc: Option<String>) -> bool {
        let this = self.clone();
        tokio::task::spawn_blocking(move || match phc {
            Some(phc) => this.verify(&password, &phc),
            None => {
                let _ = this.hash(&password);
                false
            }
        })
        .await
        .unwrap_or(false)
    }
}

/// Secret TOTP mới (160 bit), dạng base32.
pub fn new_totp_secret() -> anyhow::Result<String> {
    Ok(Secret::from(random_bytes::<20>()?).to_base32())
}

fn totp(secret_b32: &str) -> anyhow::Result<Totp> {
    let secret = Secret::try_from_base32(secret_b32)
        .map_err(|e| anyhow::anyhow!("invalid TOTP secret: {e}"))?;
    totp_rs::Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(TOTP_SKEW)
        .with_step_duration(TOTP_STEP)
        .with_secret(secret)
        .build()
        .map_err(|e| anyhow::anyhow!("TOTP: {e}"))
}

/// Kiểm tra mã TOTP lúc `now`. Trả bước thời gian của mã nếu đúng và mới hơn
/// `last_step` (mã đã dùng thì không nhận lại).
pub fn verify_totp(secret_b32: &str, code: &str, now: i64, last_step: i64) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let now = u64::try_from(now).ok()?;
    let step = totp(secret_b32).ok()?.check(&code, now)?;
    let step = i64::try_from(step).ok()?;
    (step > last_step).then_some(step)
}

/// Mã TOTP hiện tại (dùng trong test).
pub fn current_totp(secret_b32: &str, now: i64) -> anyhow::Result<String> {
    let now = u64::try_from(now).context("negative time")?;
    Ok(totp(secret_b32)?.generate(now).to_string())
}

/// URI `otpauth://` để ứng dụng xác thực quét.
pub fn otpauth_uri(username: &str, secret_b32: &str) -> String {
    format!(
        "otpauth://totp/{TOTP_ISSUER}:{user}?secret={secret_b32}&issuer={TOTP_ISSUER}&algorithm=SHA1&digits=6&period={TOTP_STEP}",
        user = percent_encode(username)
    )
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Mã QR dạng SVG (chỉ gồm `<svg>` và `<path>`, an toàn để chèn vào trang).
pub fn qr_svg(text: &str) -> anyhow::Result<String> {
    let qr = QrCode::encode_text(text, QrCodeEcc::Medium)
        .map_err(|e| anyhow::anyhow!("QR code: {e:?}"))?;
    let border = 4;
    let size = qr.size() + border * 2;
    let mut path = String::new();
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            if qr.get_module(x, y) {
                path.push_str(&format!("M{},{}h1v1h-1z", x + border, y + border));
            }
        }
    }
    Ok(format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" width="240" height="240" shape-rendering="crispEdges" role="img" aria-label="QR TOTP"><rect width="100%" height="100%" fill="#fff"/><path d="{path}" fill="#000"/></svg>"##
    ))
}

/// Token session mới (256 bit, hex) và SHA-256 của nó để lưu DB.
pub fn new_session_token() -> anyhow::Result<(String, String)> {
    let token = fm_proto::hex::encode(&random_bytes::<32>()?);
    let hash = hash_token(&token);
    Ok((token, hash))
}

pub fn hash_token(token: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
    fm_proto::hex::encode(digest.as_ref())
}

/// Mật khẩu tạm 20 ký tự, bỏ các ký tự dễ nhầm (0/O, 1/l/I).
pub fn temp_password() -> anyhow::Result<String> {
    const ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut out = String::with_capacity(20);
    while out.len() < 20 {
        for b in random_bytes::<32>()? {
            // Bỏ giá trị lớn để không lệch phân bố.
            let limit = 256 - 256 % ALPHABET.len();
            if usize::from(b) < limit && out.len() < 20 {
                out.push(char::from(ALPHABET[usize::from(b) % ALPHABET.len()]));
            }
        }
    }
    Ok(out)
}

/// Tên đăng nhập: 1–64 ký tự `[A-Za-z0-9._-]`.
pub fn valid_username(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Lần chạy đầu (bảng `users` rỗng): tạo tài khoản `admin` với mật khẩu tạm.
/// Trả mật khẩu tạm để in ra log; `None` nếu đã có tài khoản.
pub async fn ensure_first_admin(
    pool: &SqlitePool,
    hashing: &PasswordHashing,
    now: i64,
) -> anyhow::Result<Option<String>> {
    let count = sqlx::query_scalar!("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await?;
    if count > 0 {
        return Ok(None);
    }
    let password = temp_password()?;
    let hash = hashing.hash_async(password.clone()).await?;
    let mut tx = pool.begin().await?;
    let id = sqlx::query_scalar!(
        r#"INSERT INTO users (username, password_hash, role, created_at)
           VALUES ('admin', ?, 'admin', ?) RETURNING id AS "id!""#,
        hash,
        now
    )
    .fetch_one(&mut *tx)
    .await?;
    let target = format!("user:{id}");
    audit::record(
        &mut tx,
        now,
        Actor::System,
        "user.create",
        Some(&target),
        &serde_json::json!({"username": "admin", "role": "admin", "first_admin": true}),
    )
    .await?;
    tx.commit().await?;
    Ok(Some(password))
}

/// Chặn dò mật khẩu: quá `max_failures` lần sai trong `window_secs` từ cùng
/// một IP thì từ chối mọi lần thử từ IP đó tới hết cửa sổ.
#[derive(Debug, Clone)]
pub struct LoginLimiter {
    inner: Arc<Mutex<HashMap<IpAddr, (u32, i64)>>>,
    max_failures: u32,
    window_secs: i64,
}

impl Default for LoginLimiter {
    fn default() -> Self {
        Self::new(10, 15 * 60)
    }
}

impl LoginLimiter {
    pub fn new(max_failures: u32, window_secs: i64) -> Self {
        Self {
            inner: Arc::default(),
            max_failures,
            window_secs,
        }
    }

    pub fn is_blocked(&self, ip: IpAddr, now: i64) -> bool {
        let map = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        map.get(&ip).is_some_and(|&(count, start)| {
            now - start < self.window_secs && count >= self.max_failures
        })
    }

    pub fn fail(&self, ip: IpAddr, now: i64) {
        let mut map = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        map.retain(|_, &mut (_, start)| now - start < self.window_secs);
        let entry = map.entry(ip).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
    }

    pub fn succeed(&self, ip: IpAddr) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_round_trip() {
        let h = PasswordHashing::insecure_fast_for_tests().unwrap();
        let phc = h.hash("correct horse battery").unwrap();
        assert!(phc.starts_with("$argon2id$"), "{phc}");
        assert!(h.verify("correct horse battery", &phc));
        assert!(!h.verify("wrong", &phc));
        assert!(!h.verify("correct horse battery", "not a hash"));
        // Mỗi lần băm có salt riêng.
        assert_ne!(phc, h.hash("correct horse battery").unwrap());
    }

    #[test]
    fn default_params_are_argon2id_owasp() {
        let phc = PasswordHashing::default().hash("x").unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{phc}");
    }

    #[test]
    fn totp_codes_are_accepted_once_and_within_skew() {
        let secret = new_totp_secret().unwrap();
        let now = 1_765_800_000;
        let code = current_totp(&secret, now).unwrap();
        let step = verify_totp(&secret, &code, now, 0).unwrap();
        assert_eq!(step, now / 30);
        // Dùng lại cùng mã: bị từ chối.
        assert_eq!(verify_totp(&secret, &code, now, step), None);
        // Đồng hồ lệch 30 giây vẫn nhận, lệch 2 phút thì không.
        assert!(verify_totp(&secret, &code, now + 30, 0).is_some());
        assert!(verify_totp(&secret, &code, now + 120, 0).is_none());
        // Có khoảng trắng (người dùng gõ "123 456") vẫn nhận.
        let spaced = format!("{} {}", &code[..3], &code[3..]);
        assert!(verify_totp(&secret, &spaced, now, 0).is_some());
        assert!(verify_totp(&secret, "abcdef", now, 0).is_none());
        assert!(verify_totp(&secret, "12345", now, 0).is_none());
    }

    #[test]
    fn otpauth_uri_and_qr() {
        let uri = otpauth_uri("ad min", "JBSWY3DPEHPK3PXP");
        assert_eq!(
            uri,
            "otpauth://totp/fleet-manager:ad%20min?secret=JBSWY3DPEHPK3PXP&issuer=fleet-manager&algorithm=SHA1&digits=6&period=30"
        );
        let svg = qr_svg(&uri).unwrap();
        assert!(svg.starts_with("<svg") && svg.ends_with("</svg>"));
        assert!(!svg.contains("<script"));
    }

    #[test]
    fn temp_password_is_long_and_unambiguous() {
        let p = temp_password().unwrap();
        assert_eq!(p.len(), 20);
        assert!(!p.contains(['0', 'O', '1', 'l', 'I']));
        assert_ne!(p, temp_password().unwrap());
    }

    #[test]
    fn session_token_hash_matches() {
        let (token, hash) = new_session_token().unwrap();
        assert_eq!(token.len(), 64);
        assert_eq!(hash_token(&token), hash);
        assert_ne!(token, hash);
    }

    #[test]
    fn limiter_blocks_after_too_many_failures() {
        let l = LoginLimiter::new(3, 60);
        let ip: IpAddr = "10.0.0.5".parse().unwrap();
        let other: IpAddr = "10.0.0.6".parse().unwrap();
        for _ in 0..3 {
            assert!(!l.is_blocked(ip, 100));
            l.fail(ip, 100);
        }
        assert!(l.is_blocked(ip, 110));
        assert!(!l.is_blocked(other, 110));
        // Hết cửa sổ thì được thử lại.
        assert!(!l.is_blocked(ip, 161));
        l.succeed(ip);
        assert!(!l.is_blocked(ip, 110));
    }

    #[test]
    fn usernames() {
        assert!(valid_username("admin"));
        assert!(valid_username("hung.bui-2"));
        assert!(!valid_username(""));
        assert!(!valid_username("a b"));
        assert!(!valid_username(&"a".repeat(65)));
    }
}
