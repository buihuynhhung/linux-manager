//! Trang tự cập nhật khi máy rảnh (`/auto-update`): ai đăng nhập cũng xem
//! được chính sách và tình trạng các máy trong phạm vi; admin tạo (có bước xác
//! nhận lần hai), bật/tắt và xóa chính sách.

use askama::Template;
use axum::Form;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;

use super::commands::error_page;
use super::machines::{TimeView, activity_text, all_tags, render, time_view};
use super::schedules::{MachineChoice, machine_choices};
use super::session::AuthUser;
use super::{WebState, internal_error};
use crate::audit::Actor;
use crate::autoupdate::{self, CPU_MAX_RANGE, IDLE_MIN_RANGE, MAX_NAME_CHARS, NewPolicy};
use crate::unix_now;

const BACK: &str = "/auto-update";

/// Một chính sách để hiển thị.
#[derive(Debug, Clone)]
pub struct PolicyView {
    pub id: i64,
    pub name: String,
    pub target: String,
    pub condition: String,
    pub window: String,
    pub user: String,
    /// Người tạo không còn là admin: chính sách không chạy.
    pub orphaned: bool,
    pub enabled: bool,
}

/// Một máy trong phạm vi của ít nhất một chính sách đang bật.
#[derive(Debug, Clone)]
pub struct MachineView {
    pub id: i64,
    pub hostname: String,
    pub online: bool,
    pub security: i64,
    pub activity: String,
    /// "Rảnh 12 phút" theo ngưỡng CPU của chính sách đầu tiên khớp.
    pub idle: Option<String>,
    pub auto_upgrades: bool,
    pub last_auto: Option<TimeView>,
    pub last_status: Option<String>,
    pub last_cmd: Option<String>,
}

#[derive(Template)]
#[template(path = "autoupdate.html")]
struct ListTpl {
    user: super::session::Nav,
    is_admin: bool,
    policies: Vec<PolicyView>,
    machines: Vec<MachineView>,
    tags: Vec<String>,
    choices: Vec<MachineChoice>,
    uu_count: usize,
}

/// "22:00 (UTC+07:00)".
fn tz_text(tz_offset_min: i64) -> String {
    let sign = if tz_offset_min < 0 { '-' } else { '+' };
    let tz = tz_offset_min.abs();
    format!("UTC{sign}{:02}:{:02}", tz / 60, tz % 60)
}

fn hhmm(min: i64) -> String {
    format!("{:02}:{:02}", min / 60, min % 60)
}

/// "Mọi lúc" hoặc "18:00–07:00 (UTC+07:00)".
fn window_text(window: Option<(i64, i64)>, tz_offset_min: i64) -> String {
    match window {
        None => "Mọi lúc".into(),
        Some((s, e)) => format!("{}–{} ({})", hhmm(s), hhmm(e), tz_text(tz_offset_min)),
    }
}

fn condition_text(idle_min: i64, cpu_max: i64) -> String {
    format!("Không ai thao tác ≥ {idle_min} phút, CPU < {cpu_max}%")
}

/// Phạm vi của một chính sách, để xét máy nào khớp.
struct Scope {
    tag: Option<String>,
    machine_id: Option<i64>,
    cpu_max: i64,
}

impl Scope {
    fn covers(&self, id: i64, tags: &[String]) -> bool {
        match (&self.tag, self.machine_id) {
            (Some(t), _) => tags.iter().any(|x| x == t),
            (None, Some(m)) => m == id,
            (None, None) => true,
        }
    }
}

pub async fn list(user: AuthUser, State(state): State<WebState>) -> Response {
    match build_list(&user, &state).await {
        Ok(tpl) => render(tpl),
        Err(err) => internal_error(err),
    }
}

async fn build_list(user: &AuthUser, state: &WebState) -> anyhow::Result<ListTpl> {
    let rows = sqlx::query!(
        r#"SELECT p.id AS "id!", p.name, p.tag, p.machine_id, p.idle_min, p.cpu_max,
                  p.window_start_min, p.window_end_min, p.tz_offset_min, p.enabled,
                  u.username AS "username?", u.role AS "role?",
                  m.hostname AS "hostname?", m.cert_fingerprint AS "fingerprint?"
           FROM auto_update_policies p
           LEFT JOIN users u ON u.id = p.created_by
           LEFT JOIN machines m ON m.id = p.machine_id
           ORDER BY p.id"#
    )
    .fetch_all(&state.pool)
    .await?;
    let mut scopes = Vec::new();
    let policies: Vec<PolicyView> = rows
        .into_iter()
        .map(|r| {
            let enabled = r.enabled != 0;
            if enabled {
                scopes.push(Scope {
                    tag: r.tag.clone(),
                    machine_id: r.machine_id,
                    cpu_max: r.cpu_max,
                });
            }
            PolicyView {
                id: r.id,
                name: r.name,
                target: match (&r.tag, r.machine_id, &r.fingerprint) {
                    (Some(tag), _, _) => format!("Tag {tag}"),
                    (None, Some(_), None) => format!(
                        "Máy {} (đã thu hồi)",
                        r.hostname.as_deref().unwrap_or_default()
                    ),
                    (None, Some(_), Some(_)) => {
                        format!("Máy {}", r.hostname.as_deref().unwrap_or_default())
                    }
                    (None, None, _) => "Tất cả máy".into(),
                },
                condition: condition_text(r.idle_min, r.cpu_max),
                window: window_text(r.window_start_min.zip(r.window_end_min), r.tz_offset_min),
                user: r.username.unwrap_or_default(),
                orphaned: r.role.as_deref() != Some("admin"),
                enabled,
            }
        })
        .collect();

    let now = unix_now();
    let mut machines = Vec::new();
    if !scopes.is_empty() {
        let rows = sqlx::query!(
            r#"SELECT m.id AS "id!", m.hostname, m.online, m.tags,
                      i.security_updates AS "security?", i.auto_upgrades,
                      s.user_activity_json, s.logged_users_json AS "logged_users_json?",
                      (SELECT c.id FROM commands c
                       WHERE c.machine_id = m.id AND c.action = 'update'
                         AND c.params_json LIKE '%"low_priority":true%'
                       ORDER BY c.created_at DESC LIMIT 1) AS last_cmd
               FROM machines m
               LEFT JOIN inventory i ON i.machine_id = m.id
               LEFT JOIN machine_state s ON s.machine_id = m.id
               WHERE m.cert_fingerprint IS NOT NULL
               ORDER BY m.hostname COLLATE NOCASE, m.id"#
        )
        .fetch_all(&state.pool)
        .await?;
        for r in rows {
            let tags: Vec<String> = serde_json::from_str(&r.tags).unwrap_or_default();
            let Some(scope) = scopes.iter().find(|s| s.covers(r.id, &tags)) else {
                continue;
            };
            let online = r.online != 0;
            let activity = match activity_text(r.user_activity_json.as_deref()) {
                Some(a) => a,
                // Agent cũ: chỉ biết có ai đăng nhập không.
                None => match r.logged_users_json.as_deref() {
                    Some("[]") => "Không ai đăng nhập".into(),
                    Some(_) => "Có người đăng nhập (agent cũ, không biết có thao tác không)".into(),
                    None => "—".into(),
                },
            };
            #[allow(clippy::cast_precision_loss)]
            let idle = online
                .then(|| {
                    state
                        .store
                        .activity()
                        .idle_for_min(r.id, now, scope.cpu_max as f32)
                })
                .flatten()
                .map(|m| format!("Rảnh {m} phút"));
            let (last_auto, last_status) = match &r.last_cmd {
                Some(id) => {
                    let c =
                        sqlx::query!("SELECT created_at, status FROM commands WHERE id = ?", id)
                            .fetch_one(&state.pool)
                            .await?;
                    (time_view(c.created_at), Some(c.status))
                }
                None => (None, None),
            };
            machines.push(MachineView {
                id: r.id,
                hostname: r.hostname,
                online,
                security: r.security.unwrap_or(0),
                activity,
                idle,
                auto_upgrades: r.auto_upgrades == Some(1),
                last_auto,
                last_status: last_status.map(|s| super::commands::status_text(&s)),
                last_cmd: r.last_cmd,
            });
        }
    }
    let uu_count = machines.iter().filter(|m| m.auto_upgrades).count();
    Ok(ListTpl {
        is_admin: user.is_admin(),
        user: user.nav(),
        policies,
        machines,
        tags: all_tags(state).await?,
        choices: machine_choices(state).await?,
        uu_count,
    })
}

/// Các trường của form, giữ dạng chuỗi để báo lỗi rõ ràng.
#[derive(Debug, Default, Deserialize)]
pub struct RawForm {
    #[serde(default)]
    name: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    idle_min: String,
    #[serde(default)]
    cpu_max: String,
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
    #[serde(default)]
    tz: String,
    #[serde(default)]
    confirm: String,
}

/// `HH:MM` → số phút từ 00:00.
fn parse_time(s: &str) -> Option<i64> {
    let (h, m) = s.trim().split_once(':')?;
    let (h, m): (i64, i64) = (h.parse().ok()?, m.parse().ok()?);
    ((0..24).contains(&h) && (0..60).contains(&m)).then_some(h * 60 + m)
}

fn parse_policy(f: &RawForm) -> Result<NewPolicy, String> {
    let name = f.name.split_whitespace().collect::<Vec<_>>().join(" ");
    if name.is_empty() {
        return Err("Đặt tên cho chính sách.".into());
    }
    if name.chars().count() > MAX_NAME_CHARS || name.chars().any(char::is_control) {
        return Err(format!(
            "Tên tối đa {MAX_NAME_CHARS} ký tự, không chứa ký tự điều khiển."
        ));
    }
    let (tag, machine_id) = match f.target.split_once(':') {
        None if f.target.trim().is_empty() => (None, None),
        Some(("tag", t)) => {
            let tag = crate::tags::normalize(t).map_err(|e| format!("Tag không hợp lệ: {e}."))?;
            (
                Some(tag.ok_or_else(|| "Tag không hợp lệ.".to_owned())?),
                None,
            )
        }
        Some(("machine", id)) => (
            None,
            Some(
                id.trim()
                    .parse::<i64>()
                    .map_err(|_| "Máy không hợp lệ.".to_owned())?,
            ),
        ),
        _ => return Err("Chọn máy cho chính sách.".into()),
    };
    let idle_min = f
        .idle_min
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|m| IDLE_MIN_RANGE.contains(m))
        .ok_or_else(|| {
            format!(
                "Thời gian rảnh phải từ {} đến {} phút.",
                IDLE_MIN_RANGE.start(),
                IDLE_MIN_RANGE.end()
            )
        })?;
    let cpu_max = f
        .cpu_max
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|c| CPU_MAX_RANGE.contains(c))
        .ok_or_else(|| {
            format!(
                "Ngưỡng CPU phải từ {}% đến {}%.",
                CPU_MAX_RANGE.start(),
                CPU_MAX_RANGE.end()
            )
        })?;
    let window = match (f.from.trim(), f.to.trim()) {
        ("", "") => None,
        (from, to) => {
            let bad = || "Khung giờ phải có cả giờ bắt đầu và kết thúc dạng HH:MM.".to_owned();
            let s = parse_time(from).ok_or_else(bad)?;
            let e = parse_time(to).ok_or_else(bad)?;
            if s == e {
                return Err("Giờ bắt đầu và kết thúc phải khác nhau.".into());
            }
            Some((s, e))
        }
    };
    let tz_offset_min =
        f.tz.trim()
            .parse::<i64>()
            .ok()
            .filter(|m| (-720..=840).contains(m))
            .ok_or_else(|| {
                "Không đọc được múi giờ của trình duyệt. Tải lại trang rồi thử lại.".to_owned()
            })?;
    Ok(NewPolicy {
        name,
        tag,
        machine_id,
        idle_min,
        cpu_max,
        window,
        tz_offset_min,
    })
}

#[derive(Template)]
#[template(path = "autoupdate_confirm.html")]
struct ConfirmTpl {
    user: super::session::Nav,
    p: NewPolicy,
    target: String,
    condition: String,
    window: String,
    target_value: String,
    from: String,
    to: String,
    single: bool,
    machines: i64,
}

/// Tạo chính sách. Luôn qua bước xác nhận: chỉ tạo khi POST lại với
/// `confirm=1`, và form được kiểm tra lại ở cả hai bước.
pub async fn create(
    user: AuthUser,
    State(state): State<WebState>,
    Form(raw): Form<RawForm>,
) -> Response {
    let fail = |status, text: &str| {
        error_page(
            status,
            &user,
            "Không tạo được chính sách",
            text,
            BACK.into(),
        )
    };
    if !user.is_admin() {
        return fail(
            StatusCode::FORBIDDEN,
            "Tài khoản này chỉ được xem, không được tạo chính sách.",
        );
    }
    let p = match parse_policy(&raw) {
        Ok(p) => p,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, &msg),
    };
    let hostname = match p.machine_id {
        None => None,
        Some(id) => match sqlx::query_scalar!(
            "SELECT hostname FROM machines WHERE id = ? AND cert_fingerprint IS NOT NULL",
            id
        )
        .fetch_optional(&state.pool)
        .await
        {
            Ok(Some(h)) => Some(h),
            Ok(None) => {
                return fail(
                    StatusCode::BAD_REQUEST,
                    "Máy đã bị thu hồi hoặc không tồn tại. Tải lại trang rồi chọn lại.",
                );
            }
            Err(err) => return internal_error(err),
        },
    };
    let now = unix_now();
    if raw.confirm == "1" {
        return match autoupdate::create(&state.pool, &p, user.id, now).await {
            Ok(_) => Redirect::to(BACK).into_response(),
            Err(err) => internal_error(err),
        };
    }
    let machines = match sqlx::query_scalar!(
        r#"SELECT COUNT(*) AS "n!: i64" FROM machines m
           WHERE m.cert_fingerprint IS NOT NULL
             AND (? IS NULL OR EXISTS (SELECT 1 FROM json_each(m.tags) t WHERE t.value = ?))
             AND (? IS NULL OR m.id = ?)"#,
        p.tag,
        p.tag,
        p.machine_id,
        p.machine_id,
    )
    .fetch_one(&state.pool)
    .await
    {
        Ok(n) => n,
        Err(err) => return internal_error(err),
    };
    render(ConfirmTpl {
        user: user.nav(),
        target: match (&p.tag, &hostname) {
            (Some(tag), _) => format!("Các máy có tag {tag} (hiện có {machines} máy)"),
            (None, Some(host)) => format!("Chỉ máy {host}"),
            (None, None) => format!("Tất cả máy (hiện có {machines} máy)"),
        },
        condition: condition_text(p.idle_min, p.cpu_max),
        window: window_text(p.window, p.tz_offset_min),
        target_value: match (&p.tag, p.machine_id) {
            (Some(tag), _) => format!("tag:{tag}"),
            (None, Some(id)) => format!("machine:{id}"),
            (None, None) => String::new(),
        },
        from: p.window.map(|(s, _)| hhmm(s)).unwrap_or_default(),
        to: p.window.map(|(_, e)| hhmm(e)).unwrap_or_default(),
        single: p.machine_id.is_some(),
        machines,
        p,
    })
}

#[derive(Debug, Deserialize)]
pub struct ToggleForm {
    #[serde(default)]
    enabled: String,
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, Html("Không có chính sách này.")).into_response()
}

fn viewer(user: &AuthUser) -> Response {
    error_page(
        StatusCode::FORBIDDEN,
        user,
        "Không đổi được chính sách",
        "Tài khoản này chỉ được xem.",
        BACK.into(),
    )
}

/// Bật (`enabled=1`) hoặc tắt chính sách.
pub async fn toggle(
    user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
    Form(form): Form<ToggleForm>,
) -> Response {
    if !user.is_admin() {
        return viewer(&user);
    }
    let enabled = form.enabled == "1";
    match autoupdate::set_enabled(&state.pool, id, enabled, Actor::User(user.id), unix_now()).await
    {
        Ok(true) => Redirect::to(BACK).into_response(),
        Ok(false) => not_found(),
        Err(err) => internal_error(err),
    }
}

/// Xóa chính sách; lệnh đã tạo trước đó không bị ảnh hưởng.
pub async fn delete(
    user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
) -> Response {
    if !user.is_admin() {
        return viewer(&user);
    }
    match autoupdate::delete(&state.pool, id, Actor::User(user.id), unix_now()).await {
        Ok(true) => Redirect::to(BACK).into_response(),
        Ok(false) => not_found(),
        Err(err) => internal_error(err),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn raw() -> RawForm {
        RawForm {
            name: "  Vá   khi rảnh ".into(),
            idle_min: "15".into(),
            cpu_max: "30".into(),
            tz: "420".into(),
            ..RawForm::default()
        }
    }

    #[test]
    fn policy_form_is_validated() {
        let p = parse_policy(&raw()).unwrap();
        assert_eq!(p.name, "Vá khi rảnh");
        assert_eq!((p.idle_min, p.cpu_max), (15, 30));
        assert_eq!(p.window, None);
        assert_eq!((p.tag, p.machine_id), (None, None));

        let mut f = raw();
        f.from = "18:00".into();
        f.to = "07:30".into();
        f.target = "tag: Kế   toán".into();
        let p = parse_policy(&f).unwrap();
        assert_eq!(p.window, Some((18 * 60, 7 * 60 + 30)));
        assert_eq!(p.tag.as_deref(), Some("Kế toán"));
        f.target = "machine:3".into();
        assert_eq!(parse_policy(&f).unwrap().machine_id, Some(3));

        for (field, bad) in [
            ("idle_min", "4"),
            ("idle_min", "121"),
            ("idle_min", "x"),
            ("cpu_max", "4"),
            ("cpu_max", "91"),
            ("from", "18:00"),
            ("tz", "900"),
            ("name", ""),
            ("target", "host:1"),
        ] {
            let mut f = raw();
            match field {
                "idle_min" => f.idle_min = bad.into(),
                "cpu_max" => f.cpu_max = bad.into(),
                "from" => f.from = bad.into(),
                "tz" => f.tz = bad.into(),
                "name" => f.name = bad.into(),
                _ => f.target = bad.into(),
            }
            assert!(parse_policy(&f).is_err(), "{field}={bad}");
        }
        let mut f = raw();
        f.from = "08:00".into();
        f.to = "08:00".into();
        assert!(parse_policy(&f).is_err());
    }

    #[test]
    fn texts() {
        assert_eq!(window_text(None, 420), "Mọi lúc");
        assert_eq!(
            window_text(Some((18 * 60, 7 * 60)), 420),
            "18:00–07:00 (UTC+07:00)"
        );
        assert_eq!(
            condition_text(15, 30),
            "Không ai thao tác ≥ 15 phút, CPU < 30%"
        );
    }
}
