//! Trang "Cài agent": lệnh tải gói `.deb` từ server và SHA-256 để đối chiếu.

use askama::Template;
use axum::extract::State;
use axum::response::Response;

use super::WebState;
use super::machines::render;
use super::session::AuthUser;
use crate::agent_package::DOWNLOAD_PATH;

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
}

pub async fn page(user: AuthUser, State(state): State<WebState>) -> Response {
    render(InstallTpl {
        user: user.nav(),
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
    })
}
