//! Trang "Cài agent": lệnh tải gói `.deb` từ server và SHA-256 để đối chiếu.

use askama::Template;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;

use super::machines::{TimeView, render, time_view};
use super::session::AuthUser;
use super::{WebState, internal_error};
use crate::agent_package::DOWNLOAD_PATH;
use crate::audit::Actor;
use crate::unix_now;

/// Token vừa tạo, hiện cho admin đúng một lần (không lưu, không log).
pub struct NewToken {
    pub token: String,
    pub expires_at: Option<TimeView>,
}

#[derive(Template)]
#[template(path = "install.html")]
struct InstallTpl {
    user: super::session::Nav,
    /// `None` khi server không có gói (chạy ngoài Docker).
    sha256: Option<String>,
    size_kib: usize,
    /// Phiên bản trong file chữ ký; `None` nếu gói chưa ký.
    signed_version: Option<String>,
    url: String,
    address: String,
    is_admin: bool,
    /// Trang có tạo được token không (server biết CA kênh agent).
    can_create_token: bool,
    new_token: Option<NewToken>,
}

pub async fn page(user: AuthUser, State(state): State<WebState>) -> Response {
    render(tpl(&user, &state, None))
}

fn tpl(user: &AuthUser, state: &WebState, new_token: Option<NewToken>) -> InstallTpl {
    InstallTpl {
        user: user.nav(),
        is_admin: user.is_admin(),
        can_create_token: state.agent_ca.is_some(),
        new_token,
        sha256: state.package.as_ref().map(|p| p.sha256().to_owned()),
        size_kib: state
            .package
            .as_ref()
            .map_or(0, |p| p.size().div_ceil(1024)),
        signed_version: state
            .package
            .as_ref()
            .and_then(|p| p.version())
            .map(|v| v.to_string()),
        url: format!("https://{}{DOWNLOAD_PATH}", state.agent_address),
        address: state.agent_address.clone(),
    }
}

/// Tạo token đăng ký máy (chỉ admin; dùng một lần, hạn 24 giờ), ghi
/// `enroll_token.create` vào audit, và hiện token cùng lệnh enroll một lần.
pub async fn create_token(user: AuthUser, State(state): State<WebState>) -> Response {
    let back = "/install".to_owned();
    if !user.is_admin() {
        return super::commands::error_page(
            StatusCode::FORBIDDEN,
            &user,
            "Không tạo được token",
            "Tài khoản này chỉ được xem, không được tạo token đăng ký.",
            back,
        );
    }
    let Some(ca) = state.agent_ca else {
        return super::commands::error_page(
            StatusCode::SERVICE_UNAVAILABLE,
            &user,
            "Không tạo được token",
            "Server chưa nạp CA kênh agent; tạo token bằng CLI.",
            back,
        );
    };
    match crate::enroll::create_token_for(&state.pool, ca, Actor::User(user.id), unix_now()).await {
        Ok((token, expires_at)) => {
            tracing::info!(
                user = user.username,
                expires_at,
                "enroll token created on the web"
            );
            let new = NewToken {
                token: token.to_string(),
                expires_at: time_view(expires_at),
            };
            render(tpl(&user, &state, Some(new)))
        }
        Err(err) => internal_error(err),
    }
}
