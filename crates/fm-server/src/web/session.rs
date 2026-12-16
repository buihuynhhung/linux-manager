//! Cookie session và extractor [`AuthUser`] cho các trang cần đăng nhập.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};

use super::WebState;
use crate::auth::hash_token;
use crate::unix_now;

/// `__Host-`: trình duyệt chỉ nhận cookie này khi có `Secure`, `Path=/` và
/// không có `Domain`, nên trang khác cùng tên miền cha không ghi đè được.
pub const SESSION_COOKIE: &str = "__Host-fm_session";

/// Giai đoạn của session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Totp,
    Setup,
    Full,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Totp => "totp",
            Stage::Setup => "setup",
            Stage::Full => "full",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "totp" => Some(Stage::Totp),
            "setup" => Some(Stage::Setup),
            "full" => Some(Stage::Full),
            _ => None,
        }
    }
}

/// Một session còn hạn cùng thông tin tài khoản.
#[derive(Debug, Clone)]
pub struct SessionRow {
    pub token_hash: String,
    pub stage: Stage,
    pub setup_secret: Option<String>,
    pub failed_attempts: i64,
    pub expires_at: i64,
    pub user_id: i64,
    pub username: String,
    pub role: String,
    pub password_hash: String,
    pub totp_secret: Option<String>,
    pub totp_last_step: i64,
}

/// Token session trong cookie của yêu cầu (nếu có).
pub fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == SESSION_COOKIE)
        .map(|(_, value)| value.to_owned())
        // Token hợp lệ luôn là 64 ký tự hex.
        .filter(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Session còn hạn ứng với cookie của yêu cầu.
pub async fn load_session(
    state: &WebState,
    headers: &HeaderMap,
) -> sqlx::Result<Option<SessionRow>> {
    let Some(token) = cookie_token(headers) else {
        return Ok(None);
    };
    let hash = hash_token(&token);
    let now = unix_now();
    let row = sqlx::query!(
        r#"SELECT s.token_hash AS "token_hash!", s.stage, s.setup_secret, s.failed_attempts, s.expires_at,
                  u.id AS "user_id!", u.username, u.role, u.password_hash, u.totp_secret,
                  u.totp_last_step
           FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.token_hash = ? AND s.expires_at > ?"#,
        hash,
        now
    )
    .fetch_optional(&state.pool)
    .await?;
    Ok(row.and_then(|r| {
        Some(SessionRow {
            token_hash: r.token_hash,
            stage: Stage::parse(&r.stage)?,
            setup_secret: r.setup_secret,
            failed_attempts: r.failed_attempts,
            expires_at: r.expires_at,
            user_id: r.user_id,
            username: r.username,
            role: r.role,
            password_hash: r.password_hash,
            totp_secret: r.totp_secret,
            totp_last_step: r.totp_last_step,
        })
    }))
}

pub fn set_cookie(token: &str, max_age: i64) -> HeaderValue {
    let value = format!(
        "{SESSION_COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={max_age}"
    );
    // Token là hex nên luôn là header hợp lệ.
    HeaderValue::from_str(&value).unwrap_or_else(|_| HeaderValue::from_static(""))
}

pub fn clear_cookie() -> HeaderValue {
    HeaderValue::from_static(
        "__Host-fm_session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
    )
}

/// Người dùng đã đăng nhập đầy đủ (mật khẩu + TOTP).
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub id: i64,
    pub username: String,
    /// `admin` hoặc `viewer`; chỉ admin được ra lệnh.
    pub role: String,
    pub expires_at: i64,
}

/// Chưa đăng nhập: chuyển tới `/login` (với htmx thì báo qua `HX-Redirect`).
pub struct LoginRequired {
    htmx: bool,
}

impl IntoResponse for LoginRequired {
    fn into_response(self) -> Response {
        if self.htmx {
            (StatusCode::UNAUTHORIZED, [("HX-Redirect", "/login")]).into_response()
        } else {
            Redirect::to("/login").into_response()
        }
    }
}

impl AuthUser {
    /// Chỉ `admin` được ra lệnh, sửa tag và quản lý người dùng; `viewer` chỉ xem.
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }
}

impl FromRequestParts<WebState> for AuthUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &WebState) -> Result<Self, Response> {
        let htmx = parts.headers.contains_key("HX-Request");
        match load_session(state, &parts.headers).await {
            Ok(Some(s)) if s.stage == Stage::Full => Ok(AuthUser {
                id: s.user_id,
                username: s.username,
                role: s.role,
                expires_at: s.expires_at,
            }),
            Ok(_) => Err(LoginRequired { htmx }.into_response()),
            Err(err) => Err(super::internal_error(err)),
        }
    }
}

/// Người đang đăng nhập, cho thanh menu của `base.html`: tên (hiện bằng
/// `{{ user }}`) và vai trò (ẩn mục chỉ admin dùng được). Rỗng ở các trang
/// đăng nhập.
#[derive(Debug, Clone, Default)]
pub struct Nav {
    pub name: String,
    pub admin: bool,
}

impl Nav {
    pub fn is_empty(&self) -> bool {
        self.name.is_empty()
    }
}

impl std::fmt::Display for Nav {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name)
    }
}

impl AuthUser {
    pub fn nav(&self) -> Nav {
        Nav {
            name: self.username.clone(),
            admin: self.is_admin(),
        }
    }
}
