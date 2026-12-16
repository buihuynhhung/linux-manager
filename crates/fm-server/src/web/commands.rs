//! Ra lệnh cho máy (Làm mới / Cập nhật / Restart / Shutdown, có bước xác nhận
//! lần hai cho Restart và Shutdown), lịch sử lệnh và nhật ký audit.

use askama::Template;
use axum::Form;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use fm_proto::{Action, DelayMin, NotifyMessage, PowerParams, UpdateMode, UpdateParams, Uuid};
use serde::Deserialize;

use super::machines::{TimeView, render, time_view};
use super::session::AuthUser;
use super::{WebState, internal_error};
use crate::audit::Actor;
use crate::commands::{self, CommandStatus, default_ttl};
use crate::unix_now;

/// Số lệnh gần đây hiện trên trang chi tiết máy.
const RECENT_LIMIT: i64 = 10;
/// Số dòng tối đa của màn hình Lịch sử và Audit.
const HISTORY_LIMIT: i64 = 200;

/// Một lệnh để hiển thị.
#[derive(Debug, Clone)]
pub struct CommandView {
    pub id: String,
    pub machine_id: i64,
    pub hostname: String,
    pub action: String,
    pub status: String,
    pub status_class: &'static str,
    pub user: String,
    pub created_at: Option<TimeView>,
    pub expires_at: Option<TimeView>,
    pub finished_at: Option<TimeView>,
    pub exit_code: Option<i64>,
    /// Còn `pending` (chưa gửi xuống máy): admin hủy được.
    pub cancellable: bool,
}

/// "Khởi động lại · chờ 5 phút" từ cột `action` và `params_json`.
fn describe(action: &str, params: Option<&str>) -> String {
    let p: serde_json::Value = params
        .and_then(|p| serde_json::from_str(p).ok())
        .unwrap_or_default();
    let delay = p["delay_min"].as_u64().unwrap_or(0);
    let wait = if delay == 0 {
        "ngay".to_owned()
    } else {
        format!("chờ {delay} phút")
    };
    match action {
        "refresh" => "Làm mới inventory".into(),
        "update" => match p["mode"].as_str() {
            Some("security") => "Cập nhật bản vá bảo mật".into(),
            _ => "Cập nhật tất cả".into(),
        },
        "reboot" => format!("Khởi động lại · {wait}"),
        "shutdown" => format!("Tắt máy · {wait}"),
        other => other.to_owned(),
    }
}

fn status_label(status: &str) -> (String, &'static str) {
    match CommandStatus::parse(status) {
        Some(CommandStatus::Pending) => ("Đang chờ".into(), "off"),
        Some(CommandStatus::Sent) => ("Đã gửi".into(), "off"),
        Some(CommandStatus::Running) => ("Đang chạy".into(), "run"),
        Some(CommandStatus::Done) => ("Xong".into(), "on"),
        Some(CommandStatus::Failed) => ("Lỗi".into(), "err"),
        Some(CommandStatus::Expired) => ("Hết hạn".into(), "warn"),
        Some(CommandStatus::Cancelled) => ("Đã hủy".into(), "off"),
        None => (status.to_owned(), "off"),
    }
}

#[allow(clippy::too_many_arguments)]
fn view(
    id: String,
    machine_id: i64,
    hostname: String,
    action: &str,
    params: Option<&str>,
    status: &str,
    user: Option<String>,
    created_at: i64,
    expires_at: i64,
    finished_at: Option<i64>,
    exit_code: Option<i64>,
) -> CommandView {
    let cancellable = CommandStatus::parse(status) == Some(CommandStatus::Pending);
    let (status, status_class) = status_label(status);
    CommandView {
        cancellable,
        id,
        machine_id,
        hostname,
        action: describe(action, params),
        status,
        status_class,
        user: user.unwrap_or_else(|| "hệ thống".into()),
        created_at: time_view(created_at),
        expires_at: time_view(expires_at),
        finished_at: finished_at.and_then(time_view),
        exit_code,
    }
}

async fn query_commands(
    state: &WebState,
    machine: Option<i64>,
    limit: i64,
) -> sqlx::Result<Vec<CommandView>> {
    let rows = sqlx::query!(
        r#"SELECT c.id AS "id!", c.machine_id, m.hostname, c.action, c.params_json, c.status,
                  u.username AS "username?", c.created_at, c.expires_at, c.finished_at,
                  c.exit_code
           FROM commands c
           JOIN machines m ON m.id = c.machine_id
           LEFT JOIN users u ON u.id = c.created_by
           WHERE (? IS NULL OR c.machine_id = ?)
           ORDER BY c.created_at DESC, c.rowid DESC
           LIMIT ?"#,
        machine,
        machine,
        limit,
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            view(
                r.id,
                r.machine_id,
                r.hostname,
                &r.action,
                r.params_json.as_deref(),
                &r.status,
                r.username,
                r.created_at,
                r.expires_at,
                r.finished_at,
                r.exit_code,
            )
        })
        .collect())
}

/// Bảng lệnh gần đây trên trang chi tiết máy (htmx tải lại khi có sự kiện).
#[derive(Template)]
#[template(path = "machine_commands.html")]
pub struct RecentTpl {
    pub machine_id: i64,
    pub commands: Vec<CommandView>,
    /// Hiện nút hủy cho lệnh đang chờ.
    pub is_admin: bool,
}

pub(crate) async fn recent_tpl(
    state: &WebState,
    machine_id: i64,
    is_admin: bool,
) -> sqlx::Result<RecentTpl> {
    Ok(RecentTpl {
        machine_id,
        is_admin,
        commands: query_commands(state, Some(machine_id), RECENT_LIMIT).await?,
    })
}

pub async fn recent(
    user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
) -> Response {
    match super::machines::query_status(&state, id).await {
        Ok(Some(_)) => {}
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(err) => return internal_error(err),
    }
    match recent_tpl(&state, id, user.is_admin()).await {
        Ok(tpl) => render(tpl),
        Err(err) => internal_error(err),
    }
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    machine: Option<i64>,
}

#[derive(Template)]
#[template(path = "history.html")]
struct HistoryTpl {
    user: super::session::Nav,
    machine: Option<(i64, String)>,
    commands: Vec<CommandView>,
    limit: i64,
}

pub async fn history(
    user: AuthUser,
    State(state): State<WebState>,
    Query(q): Query<HistoryQuery>,
) -> Response {
    let commands = match query_commands(&state, q.machine, HISTORY_LIMIT).await {
        Ok(c) => c,
        Err(err) => return internal_error(err),
    };
    let machine = match q.machine {
        None => None,
        Some(id) => {
            match sqlx::query_scalar!("SELECT hostname FROM machines WHERE id = ?", id)
                .fetch_optional(&state.pool)
                .await
            {
                Ok(h) => h.map(|h| (id, h)),
                Err(err) => return internal_error(err),
            }
        }
    };
    render(HistoryTpl {
        user: user.nav(),
        machine,
        commands,
        limit: HISTORY_LIMIT,
    })
}

#[derive(Template)]
#[template(path = "command.html")]
struct CommandTpl {
    user: super::session::Nav,
    cmd: CommandView,
    message: String,
    log: Option<String>,
}

pub async fn command_detail(
    user: AuthUser,
    State(state): State<WebState>,
    Path(cmd_id): Path<String>,
) -> Response {
    // Chỉ nhận UUID hợp lệ, viết lại ở dạng chuẩn.
    let Ok(id) = cmd_id.parse::<Uuid>() else {
        return not_found();
    };
    let id = id.to_string();
    let row = match sqlx::query!(
        r#"SELECT c.id AS "id!", c.machine_id, m.hostname, c.action, c.params_json, c.status,
                  u.username AS "username?", c.created_at, c.expires_at, c.finished_at,
                  c.exit_code, c.log
           FROM commands c
           JOIN machines m ON m.id = c.machine_id
           LEFT JOIN users u ON u.id = c.created_by
           WHERE c.id = ?"#,
        id
    )
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(err),
    };
    let message = row
        .params_json
        .as_deref()
        .and_then(|p| serde_json::from_str::<serde_json::Value>(p).ok())
        .and_then(|p| p["message"].as_str().map(str::to_owned))
        .unwrap_or_default();
    let cmd = view(
        row.id,
        row.machine_id,
        row.hostname,
        &row.action,
        row.params_json.as_deref(),
        &row.status,
        row.username,
        row.created_at,
        row.expires_at,
        row.finished_at,
        row.exit_code,
    );
    render(CommandTpl {
        user: user.nav(),
        cmd,
        message,
        log: row.log,
    })
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, Html("Không có lệnh này.")).into_response()
}

/// Form ra lệnh. Mọi trường là chuỗi để báo lỗi rõ ràng thay vì 422 chung.
#[derive(Debug, Deserialize)]
pub struct CommandForm {
    action: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    delay_min: String,
    #[serde(default)]
    message: String,
    /// "1" ở bước xác nhận lần hai.
    #[serde(default)]
    confirm: String,
}

/// Kiểm tra form, dựng `Action`. Lỗi trả câu báo cho người dùng.
fn parse_form(f: &CommandForm) -> Result<Action, String> {
    let power = || -> Result<PowerParams, String> {
        let delay: u8 = f
            .delay_min
            .trim()
            .parse()
            .map_err(|_| "Thời gian chờ phải là số phút từ 0 đến 30.".to_owned())?;
        let delay_min =
            DelayMin::new(delay).map_err(|_| "Thời gian chờ phải từ 0 đến 30 phút.".to_owned())?;
        // Trình duyệt gửi xuống dòng trong textarea là CRLF.
        let text = f.message.replace("\r\n", "\n").trim().to_owned();
        let message = NotifyMessage::new(text)
            .map_err(|_| "Lời nhắn tối đa 500 byte và không chứa ký tự điều khiển.".to_owned())?;
        Ok(PowerParams { delay_min, message })
    };
    match f.action.as_str() {
        "refresh" => Ok(Action::Refresh),
        "update" => {
            let mode = match f.mode.as_str() {
                "security" => UpdateMode::Security,
                "all" => UpdateMode::All,
                _ => return Err("Chọn kiểu cập nhật: bảo mật hoặc tất cả.".into()),
            };
            Ok(Action::Update(UpdateParams { mode }))
        }
        "reboot" => Ok(Action::Reboot(power()?)),
        "shutdown" => Ok(Action::Shutdown(power()?)),
        _ => Err("Lệnh không hợp lệ.".into()),
    }
}

#[derive(Template)]
#[template(path = "confirm.html")]
struct ConfirmTpl {
    user: super::session::Nav,
    machine_id: i64,
    online: bool,
    action: &'static str,
    title: String,
    delay_min: u8,
    message: String,
    ttl_min: i64,
}

#[derive(Template)]
#[template(path = "message.html")]
struct MessageTpl {
    user: super::session::Nav,
    title: String,
    text: String,
    back: String,
}

fn message_page(status: StatusCode, user: &AuthUser, text: &str, back: String) -> Response {
    error_page(status, user, "Không tạo được lệnh", text, back)
}

/// Trang báo lỗi cho người dùng, có liên kết quay lại.
pub(crate) fn error_page(
    status: StatusCode,
    user: &AuthUser,
    title: &str,
    text: &str,
    back: String,
) -> Response {
    let mut resp = render(MessageTpl {
        user: user.nav(),
        title: title.to_owned(),
        text: text.to_owned(),
        back,
    });
    *resp.status_mut() = status;
    resp
}

pub async fn create(
    user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
    Form(form): Form<CommandForm>,
) -> Response {
    let back = format!("/machines/{id}");
    if !user.is_admin() {
        return message_page(
            StatusCode::FORBIDDEN,
            &user,
            "Tài khoản này chỉ được xem, không được ra lệnh.",
            back,
        );
    }
    let machine = match sqlx::query!(
        "SELECT hostname, online FROM machines WHERE id = ? AND cert_fingerprint IS NOT NULL",
        id
    )
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(m)) => m,
        Ok(None) => return (StatusCode::NOT_FOUND, Html("Không có máy này.")).into_response(),
        Err(err) => return internal_error(err),
    };
    let action = match parse_form(&form) {
        Ok(a) => a,
        Err(msg) => return message_page(StatusCode::BAD_REQUEST, &user, &msg, back),
    };

    // Restart và Shutdown phải xác nhận lần hai.
    if let Action::Reboot(p) | Action::Shutdown(p) = &action
        && form.confirm != "1"
    {
        let (name, verb) = match action {
            Action::Reboot(_) => ("reboot", "Khởi động lại"),
            _ => ("shutdown", "Tắt"),
        };
        return render(ConfirmTpl {
            user: user.nav(),
            machine_id: id,
            online: machine.online != 0,
            action: name,
            title: format!("{verb} máy {}?", machine.hostname),
            delay_min: p.delay_min.get(),
            message: p.message.as_str().to_owned(),
            ttl_min: default_ttl(&action) / 60,
        });
    }

    match commands::create(
        &state.pool,
        &state.registry,
        id,
        &action,
        Actor::User(user.id),
        unix_now(),
    )
    .await
    {
        Ok(_) => {
            state.store.notify(id);
            Redirect::to(&back).into_response()
        }
        Err(err) => internal_error(err),
    }
}

/// Số máy tối đa trong một thao tác hàng loạt.
const BULK_MAX: usize = 200;

#[derive(Debug, Clone)]
pub struct BulkMachine {
    pub id: i64,
    pub hostname: String,
    pub online: bool,
}

#[derive(Template)]
#[template(path = "bulk_confirm.html")]
struct BulkConfirmTpl {
    user: super::session::Nav,
    title: String,
    machines: Vec<BulkMachine>,
    offline: usize,
    ttl: String,
    action: String,
    mode: String,
    is_power: bool,
    delay_min: u8,
    message: String,
}

/// Form hàng loạt: các trường của [`CommandForm`] cộng nhiều `machine=<id>`.
fn parse_bulk(pairs: Vec<(String, String)>) -> Result<(Vec<i64>, CommandForm), String> {
    let mut ids: Vec<i64> = Vec::new();
    let mut form = CommandForm {
        action: String::new(),
        mode: String::new(),
        delay_min: String::new(),
        message: String::new(),
        confirm: String::new(),
    };
    for (key, value) in pairs {
        match key.as_str() {
            "machine" => {
                let id: i64 = value
                    .trim()
                    .parse()
                    .map_err(|_| "Danh sách máy không hợp lệ.".to_owned())?;
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            "action" => form.action = value,
            "mode" => form.mode = value,
            "delay_min" => form.delay_min = value,
            "message" => form.message = value,
            "confirm" => form.confirm = value,
            _ => {}
        }
    }
    if ids.is_empty() {
        return Err("Chọn ít nhất một máy.".into());
    }
    if ids.len() > BULK_MAX {
        return Err(format!("Tối đa {BULK_MAX} máy mỗi lần."));
    }
    Ok((ids, form))
}

fn ttl_text(secs: i64) -> String {
    if secs % 3600 == 0 {
        format!("{} giờ", secs / 3600)
    } else {
        format!("{} phút", secs / 60)
    }
}

/// Gửi cùng một lệnh tới nhiều máy. Mọi lệnh hàng loạt (kể cả Làm mới và
/// Cập nhật) phải qua bước xác nhận lần hai; lệnh chỉ được tạo khi POST lại
/// với `confirm=1`, và tham số được kiểm tra lại ở cả hai bước.
pub async fn bulk(
    user: AuthUser,
    State(state): State<WebState>,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Response {
    let back = "/".to_owned();
    if !user.is_admin() {
        return message_page(
            StatusCode::FORBIDDEN,
            &user,
            "Tài khoản này chỉ được xem, không được ra lệnh.",
            back,
        );
    }
    let (ids, form) = match parse_bulk(pairs) {
        Ok(v) => v,
        Err(msg) => return message_page(StatusCode::BAD_REQUEST, &user, &msg, back),
    };
    let action = match parse_form(&form) {
        Ok(a) => a,
        Err(msg) => return message_page(StatusCode::BAD_REQUEST, &user, &msg, back),
    };

    let mut machines = Vec::with_capacity(ids.len());
    for &id in &ids {
        match sqlx::query!(
            "SELECT hostname, online FROM machines WHERE id = ? AND cert_fingerprint IS NOT NULL",
            id
        )
        .fetch_optional(&state.pool)
        .await
        {
            Ok(Some(m)) => machines.push(BulkMachine {
                id,
                hostname: m.hostname,
                online: m.online != 0,
            }),
            Ok(None) => {
                return message_page(
                    StatusCode::BAD_REQUEST,
                    &user,
                    "Có máy đã bị thu hồi hoặc không tồn tại. Tải lại danh sách rồi chọn lại.",
                    back,
                );
            }
            Err(err) => return internal_error(err),
        }
    }

    if form.confirm != "1" {
        let value = serde_json::to_value(&action).unwrap_or_default();
        let name = value["action"].as_str().unwrap_or_default().to_owned();
        let params = value.get("params").map(ToString::to_string);
        let (is_power, delay_min, message) = match &action {
            Action::Reboot(p) | Action::Shutdown(p) => {
                (true, p.delay_min.get(), p.message.as_str().to_owned())
            }
            _ => (false, 0, String::new()),
        };
        machines.sort_by_key(|m| m.hostname.to_lowercase());
        return render(BulkConfirmTpl {
            user: user.nav(),
            title: format!(
                "{} trên {} máy?",
                describe(&name, params.as_deref()),
                machines.len()
            ),
            offline: machines.iter().filter(|m| !m.online).count(),
            machines,
            ttl: ttl_text(default_ttl(&action)),
            mode: match &action {
                Action::Update(p) => match p.mode {
                    UpdateMode::Security => "security".into(),
                    UpdateMode::All => "all".into(),
                },
                _ => String::new(),
            },
            action: name,
            is_power,
            delay_min,
            message,
        });
    }

    match commands::create_many(
        &state.pool,
        &state.registry,
        &ids,
        &action,
        Actor::User(user.id),
        unix_now(),
    )
    .await
    {
        Ok(_) => {
            for &id in &ids {
                state.store.notify(id);
            }
            Redirect::to("/history").into_response()
        }
        Err(err) => internal_error(err),
    }
}

#[derive(Debug, Clone)]
pub struct AuditView {
    pub ts: Option<TimeView>,
    pub user: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}

#[derive(Template)]
#[template(path = "audit.html")]
struct AuditTpl {
    user: super::session::Nav,
    entries: Vec<AuditView>,
    limit: i64,
}

pub async fn audit(user: AuthUser, State(state): State<WebState>) -> Response {
    let rows = match sqlx::query!(
        r#"SELECT a.ts, u.username AS "username?", a.action, a.target, a.detail
           FROM audit_log a LEFT JOIN users u ON u.id = a.user_id
           ORDER BY a.id DESC LIMIT ?"#,
        HISTORY_LIMIT
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(err) => return internal_error(err),
    };
    render(AuditTpl {
        user: user.nav(),
        entries: rows
            .into_iter()
            .map(|r| AuditView {
                ts: time_view(r.ts),
                user: r.username.unwrap_or_else(|| "hệ thống".into()),
                action: r.action,
                target: r.target.unwrap_or_default(),
                detail: r.detail.unwrap_or_default(),
            })
            .collect(),
        limit: HISTORY_LIMIT,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn form(action: &str, mode: &str, delay: &str, message: &str) -> CommandForm {
        CommandForm {
            action: action.into(),
            mode: mode.into(),
            delay_min: delay.into(),
            message: message.into(),
            confirm: String::new(),
        }
    }

    #[test]
    fn form_is_validated() {
        assert_eq!(
            parse_form(&form("refresh", "", "", "")),
            Ok(Action::Refresh)
        );
        assert!(matches!(
            parse_form(&form("update", "security", "", "")),
            Ok(Action::Update(UpdateParams {
                mode: UpdateMode::Security
            }))
        ));
        assert!(parse_form(&form("update", "", "", "")).is_err());
        assert!(parse_form(&form("reboot", "", "31", "")).is_err());
        assert!(parse_form(&form("reboot", "", "-1", "")).is_err());
        assert!(parse_form(&form("reboot", "", "", "")).is_err());
        assert!(parse_form(&form("shutdown", "", "0", &"x".repeat(501))).is_err());
        assert!(parse_form(&form("shutdown", "", "0", "a\u{7}b")).is_err());
        assert!(parse_form(&form("shell", "", "", "")).is_err());
        let Ok(Action::Reboot(p)) = parse_form(&form("reboot", "", " 5 ", "Lưu bài\r\nnhé "))
        else {
            panic!("valid reboot")
        };
        assert_eq!(p.delay_min.get(), 5);
        assert_eq!(p.message.as_str(), "Lưu bài\nnhé");
    }

    fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
        p.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect()
    }

    #[test]
    fn bulk_form_is_validated() {
        let (ids, f) = parse_bulk(pairs(&[
            ("machine", "3"),
            ("machine", "1"),
            ("machine", "3"),
            ("action", "refresh"),
        ]))
        .unwrap();
        assert_eq!(ids, [3, 1]);
        assert_eq!(f.action, "refresh");
        assert!(parse_bulk(pairs(&[("action", "refresh")])).is_err());
        assert!(parse_bulk(pairs(&[("machine", "x"), ("action", "refresh")])).is_err());
        let many: Vec<(String, String)> = (0..201)
            .map(|i| ("machine".to_owned(), i.to_string()))
            .collect();
        assert!(parse_bulk(many).is_err());
        assert_eq!(ttl_text(15 * 60), "15 phút");
        assert_eq!(ttl_text(24 * 3600), "24 giờ");
    }

    #[test]
    fn descriptions() {
        assert_eq!(describe("refresh", None), "Làm mới inventory");
        assert_eq!(
            describe("update", Some(r#"{"mode":"security"}"#)),
            "Cập nhật bản vá bảo mật"
        );
        assert_eq!(
            describe("reboot", Some(r#"{"delay_min":5,"message":""}"#)),
            "Khởi động lại · chờ 5 phút"
        );
        assert_eq!(
            describe("shutdown", Some(r#"{"delay_min":0,"message":""}"#)),
            "Tắt máy · ngay"
        );
    }
}

#[derive(Debug, Deserialize)]
pub struct CancelForm {
    /// `machine`: quay về trang máy; khác: về trang chi tiết lệnh.
    #[serde(default)]
    next: String,
}

/// Hủy lệnh còn `pending` (chỉ admin), ghi `command.cancel` vào audit.
pub async fn cancel(
    user: AuthUser,
    State(state): State<WebState>,
    Path(cmd_id): Path<String>,
    Form(form): Form<CancelForm>,
) -> Response {
    let Ok(id) = cmd_id.parse::<Uuid>() else {
        return not_found();
    };
    let detail = format!("/history/{id}");
    if !user.is_admin() {
        return error_page(
            StatusCode::FORBIDDEN,
            &user,
            "Không hủy được lệnh",
            "Tài khoản này chỉ được xem, không được hủy lệnh.",
            detail,
        );
    }
    match commands::cancel(&state.pool, id, Actor::User(user.id), unix_now()).await {
        Ok((commands::CancelOutcome::Cancelled, Some(machine_id))) => {
            state.store.notify(machine_id);
            let back = if form.next == "machine" {
                format!("/machines/{machine_id}")
            } else {
                detail
            };
            Redirect::to(&back).into_response()
        }
        Ok((commands::CancelOutcome::NotFound, _)) => not_found(),
        Ok(_) => error_page(
            StatusCode::CONFLICT,
            &user,
            "Không hủy được lệnh",
            "Lệnh đã được gửi xuống máy hoặc đã xong; chỉ hủy được lệnh còn đang chờ.",
            detail,
        ),
        Err(err) => internal_error(err),
    }
}
