//! Lịch sử lệnh (`/history`) và nhật ký audit (`/audit`): lọc theo máy,
//! người, lệnh/thao tác, trạng thái, khoảng ngày; phân trang 100 dòng.

use askama::Template;
use axum::extract::{Query, State};
use axum::response::Response;
use serde::Deserialize;

use super::commands::{CommandView, view};
use super::machines::{TimeView, percent_encode, render, time_view};
use super::session::AuthUser;
use super::{WebState, internal_error};
use crate::commands::CommandStatus;

/// Số dòng mỗi trang.
pub const PAGE_SIZE: i64 = 100;
/// Trang xa nhất được phép (tránh OFFSET quá lớn).
const MAX_PAGE: i64 = 10_000;

/// Một lựa chọn trong ô `<select>`.
#[derive(Debug, Clone)]
pub struct Choice {
    pub value: String,
    pub label: String,
}

/// Khoảng ngày `from`/`to` (`YYYY-MM-DD`, theo múi giờ của trình duyệt gửi
/// kèm trong `tz`, phút lệch so với UTC) đổi sang Unix giây `[start, end)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DateRange {
    pub from: String,
    pub to: String,
    pub start: Option<i64>,
    pub end: Option<i64>,
}

/// Unix giây lúc 00:00 của `date` (`YYYY-MM-DD`) ở múi giờ lệch `tz_min` phút.
fn day_start(date: &str, tz_min: i64) -> Option<i64> {
    let mut it = date.trim().splitn(3, '-');
    let y: i32 = it.next()?.parse().ok()?;
    let m: u8 = it.next()?.parse().ok()?;
    let d: u8 = it.next()?.parse().ok()?;
    let month = time::Month::try_from(m).ok()?;
    let date = time::Date::from_calendar_date(y, month, d).ok()?;
    Some(date.midnight().assume_utc().unix_timestamp() - tz_min * 60)
}

impl DateRange {
    fn parse(from: &str, to: &str, tz: &str) -> Self {
        // Múi giờ thật nằm trong -12:00…+14:00.
        let tz_min = tz
            .trim()
            .parse::<i64>()
            .ok()
            .filter(|m| (-720..=840).contains(m))
            .unwrap_or(0);
        let start = day_start(from, tz_min);
        // `to` tính cả ngày đó: cận trên là 00:00 hôm sau.
        let end = day_start(to, tz_min).map(|t| t + 86_400);
        Self {
            from: if start.is_some() {
                from.trim().to_owned()
            } else {
                String::new()
            },
            to: if end.is_some() {
                to.trim().to_owned()
            } else {
                String::new()
            },
            start,
            end,
        }
    }
}

fn page_of(s: &str) -> i64 {
    s.trim()
        .parse::<i64>()
        .ok()
        .filter(|p| (1..=MAX_PAGE).contains(p))
        .unwrap_or(1)
}

/// Ghép `khóa=giá trị` (bỏ giá trị rỗng) thành chuỗi truy vấn không có `?`.
fn join_query(pairs: &[(&str, String)]) -> String {
    pairs
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{k}={}", percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Liên kết trang trước/sau, giữ bộ lọc.
#[derive(Debug, Clone, Default)]
pub struct Pager {
    pub page: i64,
    pub prev: Option<String>,
    pub next: Option<String>,
}

impl Pager {
    fn new(path: &str, base: &str, page: i64, has_next: bool) -> Self {
        let link = |p: i64| {
            let mut q = base.to_owned();
            if p > 1 {
                if !q.is_empty() {
                    q.push('&');
                }
                q.push_str(&format!("page={p}"));
            }
            if q.is_empty() {
                path.to_owned()
            } else {
                format!("{path}?{q}")
            }
        };
        Self {
            page,
            prev: (page > 1).then(|| link(page - 1)),
            next: has_next.then(|| link(page + 1)),
        }
    }
}

async fn user_choices(state: &WebState) -> sqlx::Result<Vec<Choice>> {
    Ok(
        sqlx::query!(r#"SELECT id AS "id!", username FROM users ORDER BY username COLLATE NOCASE"#)
            .fetch_all(&state.pool)
            .await?
            .into_iter()
            .map(|u| Choice {
                value: u.id.to_string(),
                label: u.username,
            })
            .collect(),
    )
}

#[derive(Debug, Default, Deserialize)]
pub struct HistoryQuery {
    #[serde(default)]
    machine: String,
    #[serde(default)]
    user: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
    #[serde(default)]
    tz: String,
    #[serde(default)]
    page: String,
}

const ACTIONS: [(&str, &str); 4] = [
    ("refresh", "Làm mới"),
    ("update", "Cập nhật"),
    ("reboot", "Khởi động lại"),
    ("shutdown", "Tắt máy"),
];

const STATUSES: [(&str, &str); 7] = [
    ("pending", "Đang chờ"),
    ("sent", "Đã gửi"),
    ("running", "Đang chạy"),
    ("done", "Xong"),
    ("failed", "Lỗi"),
    ("expired", "Hết hạn"),
    ("cancelled", "Đã hủy"),
];

fn choices(items: &[(&str, &str)]) -> Vec<Choice> {
    items
        .iter()
        .map(|(v, l)| Choice {
            value: (*v).to_owned(),
            label: (*l).to_owned(),
        })
        .collect()
}

#[derive(Template)]
#[template(path = "history.html")]
struct HistoryTpl {
    user: super::session::Nav,
    machine: Option<(i64, String)>,
    commands: Vec<CommandView>,
    users: Vec<Choice>,
    actions: Vec<Choice>,
    statuses: Vec<Choice>,
    f_user: String,
    f_action: String,
    f_status: String,
    range: DateRange,
    filtered: bool,
    pager: Pager,
}

pub async fn history(
    user: AuthUser,
    State(state): State<WebState>,
    Query(q): Query<HistoryQuery>,
) -> Response {
    let machine_id = q.machine.trim().parse::<i64>().ok();
    let user_id = q.user.trim().parse::<i64>().ok();
    let action = ACTIONS
        .iter()
        .find(|(v, _)| *v == q.action)
        .map(|(v, _)| *v);
    let status = CommandStatus::parse(&q.status).map(CommandStatus::as_str);
    let range = DateRange::parse(&q.from, &q.to, &q.tz);
    let page = page_of(&q.page);
    let offset = (page - 1) * PAGE_SIZE;
    let limit = PAGE_SIZE + 1;

    let load = async {
        let rows = sqlx::query!(
            r#"SELECT c.id AS "id!", c.machine_id, m.hostname, c.action, c.params_json, c.status,
                      u.username AS "username?", c.created_at, c.expires_at, c.finished_at,
                      c.exit_code
               FROM commands c
               JOIN machines m ON m.id = c.machine_id
               LEFT JOIN users u ON u.id = c.created_by
               WHERE (? IS NULL OR c.machine_id = ?)
                 AND (? IS NULL OR c.created_by = ?)
                 AND (? IS NULL OR c.action = ?)
                 AND (? IS NULL OR c.status = ?)
                 AND (? IS NULL OR c.created_at >= ?)
                 AND (? IS NULL OR c.created_at < ?)
               ORDER BY c.created_at DESC, c.rowid DESC
               LIMIT ? OFFSET ?"#,
            machine_id,
            machine_id,
            user_id,
            user_id,
            action,
            action,
            status,
            status,
            range.start,
            range.start,
            range.end,
            range.end,
            limit,
            offset,
        )
        .fetch_all(&state.pool)
        .await?;
        let machine = match machine_id {
            None => None,
            Some(id) => sqlx::query_scalar!("SELECT hostname FROM machines WHERE id = ?", id)
                .fetch_optional(&state.pool)
                .await?
                .map(|h| (id, h)),
        };
        let users = user_choices(&state).await?;
        Ok::<_, sqlx::Error>((rows, machine, users))
    };
    let (rows, machine, users) = match load.await {
        Ok(v) => v,
        Err(err) => return internal_error(err),
    };
    let has_next = rows.len() as i64 > PAGE_SIZE;
    let commands = rows
        .into_iter()
        .take(usize::try_from(PAGE_SIZE).unwrap_or(usize::MAX))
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
        .collect();
    let f_user = user_id.map(|u| u.to_string()).unwrap_or_default();
    let base = join_query(&[
        (
            "machine",
            machine_id.map(|m| m.to_string()).unwrap_or_default(),
        ),
        ("user", f_user.clone()),
        ("action", action.unwrap_or_default().to_owned()),
        ("status", status.unwrap_or_default().to_owned()),
        ("from", range.from.clone()),
        ("to", range.to.clone()),
        (
            "tz",
            if range.start.is_some() || range.end.is_some() {
                q.tz.trim().to_owned()
            } else {
                String::new()
            },
        ),
    ]);
    render(HistoryTpl {
        user: user.nav(),
        machine,
        commands,
        users,
        actions: choices(&ACTIONS),
        statuses: choices(&STATUSES),
        filtered: user_id.is_some()
            || action.is_some()
            || status.is_some()
            || range.start.is_some()
            || range.end.is_some(),
        f_user,
        f_action: action.unwrap_or_default().to_owned(),
        f_status: status.unwrap_or_default().to_owned(),
        range,
        pager: Pager::new("/history", &base, page, has_next),
    })
}

pub struct AuditView {
    pub ts: Option<TimeView>,
    pub user: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct AuditQuery {
    /// id người dùng, hoặc `system` cho thao tác từ CLI/hệ thống.
    #[serde(default)]
    user: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
    #[serde(default)]
    tz: String,
    #[serde(default)]
    page: String,
}

#[derive(Template)]
#[template(path = "audit.html")]
struct AuditTpl {
    user: super::session::Nav,
    entries: Vec<AuditView>,
    users: Vec<Choice>,
    actions: Vec<String>,
    f_user: String,
    f_action: String,
    range: DateRange,
    filtered: bool,
    pager: Pager,
}

pub async fn audit(
    user: AuthUser,
    State(state): State<WebState>,
    Query(q): Query<AuditQuery>,
) -> Response {
    let system = q.user.trim() == "system";
    let user_id = q.user.trim().parse::<i64>().ok();
    let range = DateRange::parse(&q.from, &q.to, &q.tz);
    let page = page_of(&q.page);
    let offset = (page - 1) * PAGE_SIZE;
    let limit = PAGE_SIZE + 1;

    let load = async {
        let actions: Vec<String> =
            sqlx::query_scalar!("SELECT DISTINCT action FROM audit_log ORDER BY action")
                .fetch_all(&state.pool)
                .await?;
        // Chỉ nhận action đã có trong nhật ký.
        let action = actions.iter().find(|a| **a == q.action).cloned();
        let rows = sqlx::query!(
            r#"SELECT a.ts, u.username AS "username?", a.action, a.target, a.detail
               FROM audit_log a LEFT JOIN users u ON u.id = a.user_id
               WHERE (? IS NULL OR a.user_id = ?)
                 AND (NOT ? OR a.user_id IS NULL)
                 AND (? IS NULL OR a.action = ?)
                 AND (? IS NULL OR a.ts >= ?)
                 AND (? IS NULL OR a.ts < ?)
               ORDER BY a.id DESC
               LIMIT ? OFFSET ?"#,
            user_id,
            user_id,
            system,
            action,
            action,
            range.start,
            range.start,
            range.end,
            range.end,
            limit,
            offset,
        )
        .fetch_all(&state.pool)
        .await?;
        let users = user_choices(&state).await?;
        Ok::<_, sqlx::Error>((rows, actions, action, users))
    };
    let (rows, actions, action, users) = match load.await {
        Ok(v) => v,
        Err(err) => return internal_error(err),
    };
    let has_next = rows.len() as i64 > PAGE_SIZE;
    let entries = rows
        .into_iter()
        .take(usize::try_from(PAGE_SIZE).unwrap_or(usize::MAX))
        .map(|r| AuditView {
            ts: time_view(r.ts),
            user: r.username.unwrap_or_else(|| "hệ thống".into()),
            action: r.action,
            target: r.target.unwrap_or_default(),
            detail: r.detail.unwrap_or_default(),
        })
        .collect();
    let f_user = if system {
        "system".to_owned()
    } else {
        user_id.map(|u| u.to_string()).unwrap_or_default()
    };
    let f_action = action.unwrap_or_default();
    let base = join_query(&[
        ("user", f_user.clone()),
        ("action", f_action.clone()),
        ("from", range.from.clone()),
        ("to", range.to.clone()),
        (
            "tz",
            if range.start.is_some() || range.end.is_some() {
                q.tz.trim().to_owned()
            } else {
                String::new()
            },
        ),
    ]);
    render(AuditTpl {
        user: user.nav(),
        entries,
        users,
        actions,
        filtered: !f_user.is_empty()
            || !f_action.is_empty()
            || range.start.is_some()
            || range.end.is_some(),
        f_user,
        f_action,
        range,
        pager: Pager::new("/audit", &base, page, has_next),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_use_the_browser_time_zone() {
        // 2026-12-16 00:00 ở UTC+7 là 2026-12-15 17:00 UTC.
        let r = DateRange::parse("2026-12-16", "2026-12-16", "420");
        assert_eq!(r.start, Some(1_797_379_200 - 7 * 3600));
        assert_eq!(r.end.zip(r.start).map(|(e, s)| e - s), Some(86_400));
        let bad = DateRange::parse("2026-13-01", "x", "9999");
        assert_eq!(bad, DateRange::default());
        assert_eq!(page_of("0"), 1);
        assert_eq!(page_of("3"), 3);
        assert_eq!(page_of("abc"), 1);
    }

    #[test]
    fn pager_keeps_filters() {
        let p = Pager::new("/history", "status=done", 2, true);
        assert_eq!(p.prev.as_deref(), Some("/history?status=done"));
        assert_eq!(p.next.as_deref(), Some("/history?status=done&page=3"));
        let p = Pager::new("/audit", "", 1, false);
        assert!(p.prev.is_none() && p.next.is_none());
    }
}
