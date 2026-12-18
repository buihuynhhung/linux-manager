//! Trang lịch bảo trì (`/schedules`): ai đăng nhập cũng xem được; admin tạo
//! (có bước xác nhận lần hai), bật/tắt và xóa lịch.

use askama::Template;
use axum::Form;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use fm_proto::{Action, UpdateMode};
use serde::Deserialize;

use super::commands::{describe, error_page, parse_action};
use super::machines::{TimeView, all_tags, render, time_view};
use super::session::AuthUser;
use super::{WebState, internal_error};
use crate::audit::Actor;
use crate::schedules::{
    self, MAX_NAME_CHARS, NewSchedule, WEEKDAY_LABELS, describe_weekdays, next_occurrence,
};
use crate::unix_now;

/// Một lịch để hiển thị.
#[derive(Debug, Clone)]
pub struct ScheduleView {
    pub id: i64,
    pub name: String,
    pub action: String,
    pub danger: bool,
    pub target: String,
    pub days: String,
    pub time: String,
    pub enabled: bool,
    pub next_run: Option<TimeView>,
    pub last_run: Option<TimeView>,
    pub user: String,
}

/// Một ô chọn thứ trong form.
#[derive(Debug, Clone)]
pub struct DayBox {
    pub value: usize,
    pub label: &'static str,
}

fn day_boxes() -> Vec<DayBox> {
    WEEKDAY_LABELS
        .iter()
        .enumerate()
        .map(|(value, label)| DayBox { value, label })
        .collect()
}

/// "22:00 (UTC+07:00)".
fn clock(time_min: i64, tz_offset_min: i64) -> String {
    let sign = if tz_offset_min < 0 { '-' } else { '+' };
    let tz = tz_offset_min.abs();
    format!(
        "{:02}:{:02} (UTC{sign}{:02}:{:02})",
        time_min / 60,
        time_min % 60,
        tz / 60,
        tz % 60
    )
}

#[derive(Template)]
#[template(path = "schedules.html")]
struct ListTpl {
    user: super::session::Nav,
    is_admin: bool,
    schedules: Vec<ScheduleView>,
    tags: Vec<String>,
    machines: Vec<MachineChoice>,
    days: Vec<DayBox>,
}

/// Một máy để chọn làm phạm vi lịch.
#[derive(Debug, Clone)]
pub struct MachineChoice {
    pub id: i64,
    pub hostname: String,
}

/// Mọi máy chưa thu hồi, theo tên.
pub(super) async fn machine_choices(state: &WebState) -> sqlx::Result<Vec<MachineChoice>> {
    Ok(sqlx::query!(
        r#"SELECT id AS "id!", hostname FROM machines
           WHERE cert_fingerprint IS NOT NULL
           ORDER BY hostname COLLATE NOCASE, id"#
    )
    .fetch_all(&state.pool)
    .await?
    .into_iter()
    .map(|r| MachineChoice {
        id: r.id,
        hostname: r.hostname,
    })
    .collect())
}

/// "Tag X", "Máy Y" hoặc "Tất cả máy".
fn target_text(tag: Option<&str>, hostname: Option<&str>) -> String {
    match (tag, hostname) {
        (Some(tag), _) => format!("Tag {tag}"),
        (None, Some(host)) => format!("Máy {host}"),
        (None, None) => "Tất cả máy".into(),
    }
}

pub async fn list(user: AuthUser, State(state): State<WebState>) -> Response {
    let rows = match sqlx::query!(
        r#"SELECT s.id AS "id!", s.name, s.action, s.params_json, s.tag, s.weekdays, s.time_min,
                  s.tz_offset_min, s.enabled, s.last_run_at, u.username AS "username?",
                  s.machine_id, m.hostname AS "hostname?", m.cert_fingerprint AS "fingerprint?"
           FROM schedules s
           LEFT JOIN users u ON u.id = s.created_by
           LEFT JOIN machines m ON m.id = s.machine_id
           ORDER BY s.time_min, s.id"#
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows,
        Err(err) => return internal_error(err),
    };
    let tags = match all_tags(&state).await {
        Ok(t) => t,
        Err(err) => return internal_error(err),
    };
    let machines = match machine_choices(&state).await {
        Ok(m) => m,
        Err(err) => return internal_error(err),
    };
    let now = unix_now();
    let schedules = rows
        .into_iter()
        .map(|r| {
            let enabled = r.enabled != 0;
            ScheduleView {
                id: r.id,
                name: r.name,
                action: describe(&r.action, r.params_json.as_deref()),
                danger: matches!(r.action.as_str(), "reboot" | "shutdown"),
                target: match (r.machine_id, r.fingerprint) {
                    (Some(_), None) => format!(
                        "Máy {} (đã thu hồi)",
                        r.hostname.as_deref().unwrap_or_default()
                    ),
                    _ => target_text(r.tag.as_deref(), r.hostname.as_deref()),
                },
                days: describe_weekdays(r.weekdays),
                time: clock(r.time_min, r.tz_offset_min),
                enabled,
                next_run: enabled
                    .then(|| next_occurrence(r.weekdays, r.time_min, r.tz_offset_min, now))
                    .flatten()
                    .and_then(time_view),
                last_run: r.last_run_at.and_then(time_view),
                user: r.username.unwrap_or_default(),
            }
        })
        .collect();
    render(ListTpl {
        is_admin: user.is_admin(),
        user: user.nav(),
        schedules,
        tags,
        machines,
        days: day_boxes(),
    })
}

/// Các trường của form tạo lịch, giữ dạng chuỗi để báo lỗi rõ ràng.
#[derive(Debug, Default)]
struct RawForm {
    name: String,
    action: String,
    mode: String,
    delay_min: String,
    message: String,
    target: String,
    days: Vec<String>,
    time: String,
    tz: String,
    confirm: String,
}

impl RawForm {
    fn from_pairs(pairs: Vec<(String, String)>) -> Self {
        let mut f = Self::default();
        for (key, value) in pairs {
            match key.as_str() {
                "name" => f.name = value,
                "action" => f.action = value,
                "mode" => f.mode = value,
                "delay_min" => f.delay_min = value,
                "message" => f.message = value,
                "target" => f.target = value,
                "day" => f.days.push(value),
                "time" => f.time = value,
                "tz" => f.tz = value,
                "confirm" => f.confirm = value,
                _ => {}
            }
        }
        f
    }
}

/// `HH:MM` → số phút từ 00:00.
fn parse_time(s: &str) -> Option<i64> {
    let (h, m) = s.trim().split_once(':')?;
    let (h, m): (i64, i64) = (h.parse().ok()?, m.parse().ok()?);
    ((0..24).contains(&h) && (0..60).contains(&m)).then_some(h * 60 + m)
}

/// Kiểm tra form, dựng lịch. Lỗi trả câu báo cho người dùng.
fn parse_schedule(f: &RawForm) -> Result<NewSchedule, String> {
    let name = f.name.split_whitespace().collect::<Vec<_>>().join(" ");
    if name.is_empty() {
        return Err("Đặt tên cho lịch.".into());
    }
    if name.chars().count() > MAX_NAME_CHARS || name.chars().any(char::is_control) {
        return Err(format!(
            "Tên lịch tối đa {MAX_NAME_CHARS} ký tự, không chứa ký tự điều khiển."
        ));
    }
    let action = parse_action(&f.action, &f.mode, &f.delay_min, &f.message)?;
    // "" = mọi máy, "tag:<tag>", "machine:<id>".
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
        _ => return Err("Chọn máy cho lịch.".into()),
    };
    let mut weekdays = 0i64;
    for d in &f.days {
        let d: usize = d
            .trim()
            .parse()
            .ok()
            .filter(|d| *d < 7)
            .ok_or_else(|| "Ngày trong tuần không hợp lệ.".to_owned())?;
        weekdays |= 1 << d;
    }
    if weekdays == 0 {
        return Err("Chọn ít nhất một ngày trong tuần.".into());
    }
    let time_min = parse_time(&f.time).ok_or_else(|| "Giờ chạy phải có dạng HH:MM.".to_owned())?;
    let tz_offset_min =
        f.tz.trim()
            .parse::<i64>()
            .ok()
            .filter(|m| (-720..=840).contains(m))
            .ok_or_else(|| {
                "Không đọc được múi giờ của trình duyệt. Tải lại trang rồi thử lại.".to_owned()
            })?;
    Ok(NewSchedule {
        name,
        action,
        tag,
        machine_id,
        weekdays,
        time_min,
        tz_offset_min,
    })
}

#[derive(Template)]
#[template(path = "schedule_confirm.html")]
struct ConfirmTpl {
    user: super::session::Nav,
    s: NewSchedule,
    title: String,
    danger: bool,
    /// Lịch cho đúng một máy.
    single: bool,
    target: String,
    days: String,
    time: String,
    machines: usize,
    action: String,
    mode: String,
    delay_min: String,
    message: String,
    target_value: String,
    day_values: Vec<usize>,
    time_value: String,
}

/// Số máy (chưa thu hồi) lịch sẽ chạm tới nếu chạy bây giờ.
async fn count_targets(
    state: &WebState,
    tag: Option<&str>,
    machine_id: Option<i64>,
) -> sqlx::Result<i64> {
    sqlx::query_scalar!(
        r#"SELECT COUNT(*) AS "n!: i64" FROM machines m
           WHERE m.cert_fingerprint IS NOT NULL
             AND (? IS NULL OR EXISTS (SELECT 1 FROM json_each(m.tags) t WHERE t.value = ?))
             AND (? IS NULL OR m.id = ?)"#,
        tag,
        tag,
        machine_id,
        machine_id,
    )
    .fetch_one(&state.pool)
    .await
}

/// Tạo lịch. Lịch tác động lên nhiều máy nên luôn qua bước xác nhận: chỉ tạo
/// khi POST lại với `confirm=1`, và form được kiểm tra lại ở cả hai bước.
pub async fn create(
    user: AuthUser,
    State(state): State<WebState>,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Response {
    let back = "/schedules".to_owned();
    let fail =
        |status, text: &str| error_page(status, &user, "Không tạo được lịch", text, back.clone());
    if !user.is_admin() {
        return fail(
            StatusCode::FORBIDDEN,
            "Tài khoản này chỉ được xem, không được tạo lịch.",
        );
    }
    let raw = RawForm::from_pairs(pairs);
    let s = match parse_schedule(&raw) {
        Ok(s) => s,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, &msg),
    };
    // Máy được chọn phải còn (chưa thu hồi), ở cả hai bước.
    let hostname = match s.machine_id {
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
        return match schedules::create(&state.pool, &s, user.id, now).await {
            Ok(_) => Redirect::to("/schedules").into_response(),
            Err(err) => internal_error(err),
        };
    }

    let machines = match count_targets(&state, s.tag.as_deref(), s.machine_id).await {
        Ok(n) => usize::try_from(n).unwrap_or_default(),
        Err(err) => return internal_error(err),
    };
    let value = serde_json::to_value(&s.action).unwrap_or_default();
    let name = value["action"].as_str().unwrap_or_default().to_owned();
    let params = value.get("params").map(ToString::to_string);
    let (delay_min, message) = match &s.action {
        Action::Reboot(p) | Action::Shutdown(p) => {
            (p.delay_min.get().to_string(), p.message.as_str().to_owned())
        }
        _ => (String::new(), String::new()),
    };
    render(ConfirmTpl {
        user: user.nav(),
        title: format!("Tạo lịch “{}”?", s.name),
        danger: matches!(s.action, Action::Reboot(_) | Action::Shutdown(_)),
        single: s.machine_id.is_some(),
        target: match (&s.tag, &hostname) {
            (Some(tag), _) => format!("Các máy có tag {tag} (hiện có {machines} máy)"),
            (None, Some(host)) => format!("Chỉ máy {host}"),
            (None, None) => format!("Tất cả máy (hiện có {machines} máy)"),
        },
        days: describe_weekdays(s.weekdays),
        time: clock(s.time_min, s.tz_offset_min),
        machines,
        mode: match &s.action {
            Action::Update(p) => match p.mode {
                UpdateMode::Security => "security".into(),
                UpdateMode::All => "all".into(),
            },
            _ => String::new(),
        },
        action: describe(&name, params.as_deref()),
        delay_min,
        message,
        target_value: match (&s.tag, s.machine_id) {
            (Some(tag), _) => format!("tag:{tag}"),
            (None, Some(id)) => format!("machine:{id}"),
            (None, None) => String::new(),
        },
        day_values: (0..7).filter(|d| s.weekdays & (1 << d) != 0).collect(),
        time_value: format!("{:02}:{:02}", s.time_min / 60, s.time_min % 60),
        s,
    })
}

#[derive(Debug, Deserialize)]
pub struct ToggleForm {
    #[serde(default)]
    enabled: String,
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, Html("Không có lịch này.")).into_response()
}

/// Bật (`enabled=1`) hoặc tắt lịch.
pub async fn toggle(
    user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
    Form(form): Form<ToggleForm>,
) -> Response {
    if !user.is_admin() {
        return error_page(
            StatusCode::FORBIDDEN,
            &user,
            "Không đổi được lịch",
            "Tài khoản này chỉ được xem.",
            "/schedules".into(),
        );
    }
    let enabled = form.enabled == "1";
    match schedules::set_enabled(&state.pool, id, enabled, Actor::User(user.id), unix_now()).await {
        Ok(true) => Redirect::to("/schedules").into_response(),
        Ok(false) => not_found(),
        Err(err) => internal_error(err),
    }
}

/// Xóa lịch; lệnh đã tạo trước đó không bị ảnh hưởng.
pub async fn delete(
    user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
) -> Response {
    if !user.is_admin() {
        return error_page(
            StatusCode::FORBIDDEN,
            &user,
            "Không xóa được lịch",
            "Tài khoản này chỉ được xem.",
            "/schedules".into(),
        );
    }
    match schedules::delete(&state.pool, id, Actor::User(user.id), unix_now()).await {
        Ok(true) => Redirect::to("/schedules").into_response(),
        Ok(false) => not_found(),
        Err(err) => internal_error(err),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn raw(days: &[&str], time: &str, tz: &str) -> RawForm {
        RawForm {
            name: "  Vá   tối thứ Sáu ".into(),
            action: "update".into(),
            mode: "security".into(),
            days: days.iter().map(|d| (*d).into()).collect(),
            time: time.into(),
            tz: tz.into(),
            ..RawForm::default()
        }
    }

    #[test]
    fn schedule_form_is_validated() {
        let s = parse_schedule(&raw(&["0", "4", "4"], "22:30", "420")).unwrap();
        assert_eq!(s.name, "Vá tối thứ Sáu");
        assert_eq!(s.weekdays, 1 | 16);
        assert_eq!(s.time_min, 22 * 60 + 30);
        assert_eq!(s.tz_offset_min, 420);
        assert_eq!(s.tag, None);
        assert_eq!(s.machine_id, None);
        assert!(parse_schedule(&raw(&[], "22:30", "420")).is_err());
        assert!(parse_schedule(&raw(&["7"], "22:30", "420")).is_err());
        assert!(parse_schedule(&raw(&["0"], "24:00", "420")).is_err());
        assert!(parse_schedule(&raw(&["0"], "9", "420")).is_err());
        assert!(parse_schedule(&raw(&["0"], "09:00", "")).is_err());
        assert!(parse_schedule(&raw(&["0"], "09:00", "900")).is_err());
        let mut f = raw(&["0"], "09:00", "0");
        f.name = "x".repeat(61);
        assert!(parse_schedule(&f).is_err());
        f.name = "ok".into();
        f.action = "shell".into();
        assert!(parse_schedule(&f).is_err());
        f.action = "reboot".into();
        f.delay_min = "31".into();
        assert!(parse_schedule(&f).is_err());
        f.delay_min = "10".into();
        f.target = "tag:  phòng   kế toán ".into();
        let s = parse_schedule(&f).unwrap();
        assert_eq!(s.tag.as_deref(), Some("phòng kế toán"));
        assert_eq!(s.machine_id, None);
        f.target = "machine:12".into();
        let s = parse_schedule(&f).unwrap();
        assert_eq!((s.tag, s.machine_id), (None, Some(12)));
        for bad in ["machine:x", "tag:  ", "host:1", "Kế toán"] {
            f.target = bad.into();
            assert!(parse_schedule(&f).is_err(), "{bad}");
        }
        assert_eq!(parse_time(" 07:05 "), Some(425));
    }

    #[test]
    fn clock_text() {
        assert_eq!(clock(22 * 60, 420), "22:00 (UTC+07:00)");
        assert_eq!(clock(5, -330), "00:05 (UTC-05:30)");
    }
}
