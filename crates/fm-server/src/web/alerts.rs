//! Cảnh báo CPU cao kéo dài (`/alerts`): ai đăng nhập cũng xem được; admin
//! đánh dấu đã xem và sửa danh sách tiến trình được bỏ qua.

use std::collections::HashMap;

use askama::Template;
use axum::Form;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use super::commands::error_page;
use super::machines::{TimeView, all_tags, render, time_view};
use super::session::AuthUser;
use super::{WebState, internal_error};
use crate::cpualert::{
    self, ACTIVE_MAX_MIN, AWAY_MIN, Level, PROC_MIN, PROC_PCT, SUSPICIOUS_MIN, SUSPICIOUS_PCT,
    TOTAL_MIN, TOTAL_PCT,
};
use crate::unix_now;

const BACK: &str = "/alerts";
/// Số cảnh báo hiện trên trang `/alerts` và trên trang máy.
const PAGE_LIMIT: i64 = 200;
const MACHINE_LIMIT: i64 = 10;

/// "40 phút", "2 giờ 5 phút".
pub(crate) fn duration_text(secs: i64) -> String {
    let min = secs.max(0) / 60;
    if min >= 60 {
        format!("{} giờ {} phút", min / 60, min % 60)
    } else {
        format!("{min} phút")
    }
}

/// Một cảnh báo để hiển thị.
#[derive(Debug, Clone)]
pub struct AlertView {
    pub id: i64,
    pub machine_id: i64,
    pub hostname: String,
    /// "Tiến trình" hoặc "Toàn máy".
    pub kind: &'static str,
    pub level: Level,
    /// "xmrig (pid 4242)", hoặc rỗng khi agent cũ không báo tiến trình.
    pub process: String,
    pub proc_name: Option<String>,
    pub exe: Option<String>,
    pub user: Option<String>,
    pub suspicious: Option<String>,
    pub started: Option<TimeView>,
    pub ended: Option<TimeView>,
    pub open: bool,
    pub duration: String,
    pub avg: String,
    pub peak: String,
    pub acked_by: Option<String>,
    pub acked_at: Option<TimeView>,
}

impl AlertView {
    pub fn acked(&self) -> bool {
        self.acked_at.is_some()
    }

    /// Cảnh báo chỉ ghi nhận thì không cần ai xem.
    pub fn needs_ack(&self) -> bool {
        self.level != Level::Info && !self.acked()
    }

    /// Có thể đưa tiến trình vào danh sách được phép (không đáng ngờ).
    pub fn allowable(&self) -> bool {
        self.level != Level::Suspicious && self.proc_name.is_some()
    }

    pub fn level_text(&self) -> &'static str {
        match self.level {
            Level::Info => "Ghi nhận",
            Level::Warn => "Cần chú ý",
            Level::Suspicious => "Đáng ngờ",
        }
    }

    pub fn level_class(&self) -> &'static str {
        match self.level {
            Level::Info => "off",
            Level::Warn => "warn",
            Level::Suspicious => "err",
        }
    }
}

async fn query_alerts(
    state: &WebState,
    machine: Option<i64>,
    limit: i64,
) -> sqlx::Result<Vec<AlertView>> {
    let rows = sqlx::query!(
        r#"SELECT a.id AS "id!", a.machine_id, m.hostname, a.kind, a.pid, a.proc_name, a.exe,
                  a.proc_user, a.suspicious, a.started_at, a.last_hot_at, a.ended_at,
                  a.cpu_sum, a.samples, a.cpu_peak, a.ack_at, a.level, u.username AS "ack_user?"
           FROM cpu_alerts a
           JOIN machines m ON m.id = a.machine_id
           LEFT JOIN users u ON u.id = a.ack_by
           WHERE m.cert_fingerprint IS NOT NULL AND (? IS NULL OR a.machine_id = ?)
           ORDER BY a.ended_at IS NULL DESC, a.ack_at IS NULL DESC, a.id DESC
           LIMIT ?"#,
        machine,
        machine,
        limit
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            #[allow(clippy::cast_precision_loss)]
            let avg = r.cpu_sum / r.samples.max(1) as f64;
            AlertView {
                id: r.id,
                machine_id: r.machine_id,
                hostname: r.hostname,
                level: Level::parse(&r.level),
                kind: if r.kind == "total" {
                    "Toàn máy"
                } else {
                    "Tiến trình"
                },
                process: match (&r.proc_name, r.pid) {
                    (Some(n), Some(pid)) => format!("{n} (pid {pid})"),
                    (Some(n), None) => n.clone(),
                    _ => String::new(),
                },
                proc_name: r.proc_name,
                exe: r.exe,
                user: r.proc_user,
                suspicious: r.suspicious,
                started: time_view(r.started_at),
                ended: r.ended_at.and_then(time_view),
                open: r.ended_at.is_none(),
                duration: duration_text(r.ended_at.unwrap_or(r.last_hot_at) - r.started_at),
                avg: format!("{avg:.0}%"),
                peak: format!("{:.0}%", r.cpu_peak),
                acked_by: r.ack_user,
                acked_at: r.ack_at.and_then(time_view),
            }
        })
        .collect())
}

/// Cảnh báo cần chú ý của một máy (đang mở, hoặc đã đóng mà chưa ai xem), để
/// hiện ở danh sách máy.
#[derive(Debug, Clone)]
pub struct AlertBadge {
    /// "CPU cao: xmrig 97% · 40 phút".
    pub text: String,
    pub title: String,
    pub suspicious: bool,
}

/// Cảnh báo cần chú ý mới nhất của mỗi máy (đang mở trước).
pub(crate) async fn attention_badges(state: &WebState) -> sqlx::Result<HashMap<i64, AlertBadge>> {
    let rows = sqlx::query!(
        r#"SELECT machine_id, kind, proc_name, suspicious, started_at, last_hot_at, ended_at,
                  cpu_sum, samples
           FROM cpu_alerts
           WHERE level <> 'info' AND (ended_at IS NULL OR ack_at IS NULL)
           ORDER BY ended_at IS NULL DESC, suspicious IS NOT NULL DESC, id DESC"#
    )
    .fetch_all(&state.pool)
    .await?;
    let mut out = HashMap::new();
    for r in rows {
        if out.contains_key(&r.machine_id) {
            continue;
        }
        #[allow(clippy::cast_precision_loss)]
        let avg = r.cpu_sum / r.samples.max(1) as f64;
        let what = match (&r.proc_name, r.kind.as_str()) {
            (Some(n), "process") => format!("{n} {avg:.0}%"),
            (Some(n), _) => format!("máy {avg:.0}% ({n})"),
            (None, _) => format!("máy {avg:.0}%"),
        };
        let dur = duration_text(r.ended_at.unwrap_or(r.last_hot_at) - r.started_at);
        let mut title = if r.ended_at.is_some() {
            "Đã hết, chưa ai xem".to_owned()
        } else {
            "Đang diễn ra".to_owned()
        };
        if let Some(s) = &r.suspicious {
            title.push_str(&format!(" · đáng ngờ: {s}"));
        }
        out.insert(
            r.machine_id,
            AlertBadge {
                text: format!("CPU cao: {what} · {dur}"),
                title,
                suspicious: r.suspicious.is_some(),
            },
        );
    }
    Ok(out)
}

/// Tiến trình ngốn CPU trong heartbeat gần nhất (trang máy, thẻ Hiện tại).
#[derive(Debug, Clone)]
pub struct ProcView {
    pub name: String,
    pub pid: u32,
    pub user: String,
    pub exe: String,
    pub pct: String,
    pub suspicious: Option<&'static str>,
}

pub(crate) fn proc_views(json: Option<&str>) -> Vec<ProcView> {
    let Some(procs) = json.and_then(|j| serde_json::from_str::<fm_proto::TopProcs>(j).ok()) else {
        return Vec::new();
    };
    procs
        .as_slice()
        .iter()
        .map(|p| ProcView {
            name: p.name().to_owned(),
            pid: p.pid(),
            user: p.user().unwrap_or_default().to_owned(),
            exe: p.exe().unwrap_or_default().to_owned(),
            pct: format!("{:.0}%", p.cpu_pct().get()),
            suspicious: cpualert::suspicion(p.name(), p.exe()),
        })
        .collect()
}

/// Thẻ cảnh báo CPU trên trang máy (htmx tải lại khi có sự kiện).
#[derive(Template)]
#[template(path = "machine_cpu_alerts.html")]
pub struct MachineAlertsTpl {
    pub machine_id: i64,
    pub alerts: Vec<AlertView>,
    pub is_admin: bool,
}

pub(crate) async fn machine_tpl(
    state: &WebState,
    machine_id: i64,
    is_admin: bool,
) -> sqlx::Result<MachineAlertsTpl> {
    Ok(MachineAlertsTpl {
        machine_id,
        is_admin,
        alerts: query_alerts(state, Some(machine_id), MACHINE_LIMIT).await?,
    })
}

pub async fn machine_alerts(
    user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
) -> Response {
    match super::machines::query_status(&state, id).await {
        Ok(Some(_)) => {}
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(err) => return internal_error(err),
    }
    match machine_tpl(&state, id, user.is_admin()).await {
        Ok(tpl) => render(tpl),
        Err(err) => internal_error(err),
    }
}

/// Một mục trong danh sách bỏ qua.
#[derive(Debug, Clone)]
pub struct IgnoreView {
    pub id: i64,
    pub name: String,
    pub scope: String,
    pub user: String,
    pub created: Option<TimeView>,
}

#[derive(Template)]
#[template(path = "alerts.html")]
struct ListTpl {
    user: super::session::Nav,
    is_admin: bool,
    alerts: Vec<AlertView>,
    ignores: Vec<IgnoreView>,
    tags: Vec<String>,
    rule: String,
}

/// Mô tả điều kiện cảnh báo, hiện ở đầu trang.
fn rule_text() -> String {
    format!(
        "Một tiến trình chiếm trên {PROC_PCT:.0}% CPU toàn máy liên tục {PROC_MIN} phút, \
         hoặc CPU toàn máy trên {TOTAL_PCT:.0}% liên tục {TOTAL_MIN} phút. Mức \
         \"Cần chú ý\" khi không ai dùng máy (không thao tác từ {AWAY_MIN} phút, khóa màn \
         hình hoặc không đăng nhập) hoặc khi đã kéo dài {ACTIVE_MAX_MIN} phút; người dùng \
         đang làm việc thì chỉ \"Ghi nhận\". Công cụ lập trình quen thuộc (trình biên dịch, \
         node, python, java, Docker…) chạy từ thư mục chuẩn luôn chỉ \"Ghi nhận\". Tiến \
         trình đáng ngờ trên {SUSPICIOUS_PCT:.0}% liên tục {SUSPICIOUS_MIN} phút là \
         \"Đáng ngờ\", bất kể người dùng và danh sách được phép."
    )
}

pub async fn list(user: AuthUser, State(state): State<WebState>) -> Response {
    let load = async {
        let alerts = query_alerts(&state, None, PAGE_LIMIT).await?;
        let ignores = sqlx::query!(
            r#"SELECT i.id AS "id!", i.proc_name, i.tag, i.created_at,
                      u.username AS "username?"
               FROM cpu_alert_ignores i LEFT JOIN users u ON u.id = i.created_by
               ORDER BY i.proc_name COLLATE NOCASE, i.id"#
        )
        .fetch_all(&state.pool)
        .await?
        .into_iter()
        .map(|r| IgnoreView {
            id: r.id,
            name: r.proc_name,
            scope: r
                .tag
                .map_or_else(|| "Mọi máy".to_owned(), |t| format!("Tag {t}")),
            user: r.username.unwrap_or_default(),
            created: time_view(r.created_at),
        })
        .collect();
        let tags = all_tags(&state).await?;
        Ok::<_, sqlx::Error>((alerts, ignores, tags))
    };
    match load.await {
        Ok((alerts, ignores, tags)) => render(ListTpl {
            is_admin: user.is_admin(),
            user: user.nav(),
            alerts,
            ignores,
            tags,
            rule: rule_text(),
        }),
        Err(err) => internal_error(err),
    }
}

fn viewer(user: &AuthUser) -> Response {
    error_page(
        StatusCode::FORBIDDEN,
        user,
        "Không thực hiện được",
        "Tài khoản này chỉ được xem.",
        BACK.into(),
    )
}

#[derive(Deserialize)]
pub struct AckForm {
    /// `machine`: quay về trang máy thay vì `/alerts`.
    #[serde(default)]
    next: String,
}

/// Đánh dấu đã xem (chỉ admin), ghi `cpu_alert.ack`.
pub async fn ack(
    user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
    Form(form): Form<AckForm>,
) -> Response {
    if !user.is_admin() {
        return viewer(&user);
    }
    let machine_id = match cpualert::ack(&state.pool, id, user.id, unix_now()).await {
        Ok(Some(m)) => {
            state.store.notify(m);
            Some(m)
        }
        // Đã có người xem rồi (hoặc không có): vẫn quay lại trang.
        Ok(None) => sqlx::query_scalar!("SELECT machine_id FROM cpu_alerts WHERE id = ?", id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten(),
        Err(err) => return internal_error(err),
    };
    match (form.next.as_str(), machine_id) {
        ("machine", Some(m)) => Redirect::to(&format!("/machines/{m}")).into_response(),
        _ => Redirect::to(BACK).into_response(),
    }
}

/// Cho phép tiến trình của một cảnh báo (mọi máy), đóng và đánh dấu đã xem
/// cảnh báo; chỉ admin, không áp dụng cho cảnh báo đáng ngờ.
pub async fn allow(
    user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
    Form(form): Form<AckForm>,
) -> Response {
    if !user.is_admin() {
        return viewer(&user);
    }
    let row = match sqlx::query!(
        "SELECT machine_id, proc_name, level FROM cpu_alerts WHERE id = ?",
        id
    )
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(err) => return internal_error(err),
    };
    let Some((machine_id, name)) = row
        .filter(|r| r.level != "suspicious")
        .and_then(|r| r.proc_name.map(|n| (r.machine_id, n)))
    else {
        return error_page(
            StatusCode::BAD_REQUEST,
            &user,
            "Không cho phép được",
            "Cảnh báo này không có tên tiến trình, hoặc tiến trình đáng ngờ.",
            BACK.into(),
        );
    };
    let now = unix_now();
    let done = async {
        cpualert::add_ignore(&state.pool, &name, None, user.id, now).await?;
        // Tiến trình đã được phép: đóng luôn cảnh báo (sẽ không mở lại).
        sqlx::query!(
            "UPDATE cpu_alerts SET ended_at = ? WHERE id = ? AND ended_at IS NULL",
            now,
            id
        )
        .execute(&state.pool)
        .await?;
        cpualert::ack(&state.pool, id, user.id, now).await
    };
    if let Err(err) = done.await {
        return internal_error(err);
    }
    state.store.notify(machine_id);
    if form.next == "machine" {
        Redirect::to(&format!("/machines/{machine_id}")).into_response()
    } else {
        Redirect::to(BACK).into_response()
    }
}

#[derive(Deserialize)]
pub struct IgnoreForm {
    #[serde(default)]
    name: String,
    /// Rỗng là mọi máy, `tag:<tag>` là các máy có tag đó.
    #[serde(default)]
    target: String,
}

/// Phạm vi trong form: `None` là mọi máy, `Some(tag)` là một tag.
fn parse_target(raw: &str) -> Result<Option<String>, &'static str> {
    if raw.is_empty() {
        return Ok(None);
    }
    let tag = raw.strip_prefix("tag:").ok_or("phạm vi không hợp lệ")?;
    match crate::tags::normalize(tag) {
        Ok(Some(t)) => Ok(Some(t)),
        _ => Err("tag không hợp lệ"),
    }
}

/// Thêm tiến trình được phép chiếm CPU (chỉ admin), ghi `cpu_alert.ignore_add`.
pub async fn add_ignore(
    user: AuthUser,
    State(state): State<WebState>,
    Form(form): Form<IgnoreForm>,
) -> Response {
    if !user.is_admin() {
        return viewer(&user);
    }
    let fail = |text: String| {
        error_page(
            StatusCode::BAD_REQUEST,
            &user,
            "Không thêm được",
            &text,
            BACK.into(),
        )
    };
    let name = match cpualert::normalize_ignore_name(&form.name) {
        Ok(n) => n,
        Err(e) => return fail(format!("Tên tiến trình không hợp lệ: {e}.")),
    };
    let tag = match parse_target(&form.target) {
        Ok(t) => t,
        Err(e) => return fail(format!("{e}.")),
    };
    match cpualert::add_ignore(&state.pool, &name, tag.as_deref(), user.id, unix_now()).await {
        Ok(_) => Redirect::to(BACK).into_response(),
        Err(err) => internal_error(err),
    }
}

/// Xóa khỏi danh sách bỏ qua (chỉ admin), ghi `cpu_alert.ignore_delete`.
pub async fn delete_ignore(
    user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
) -> Response {
    if !user.is_admin() {
        return viewer(&user);
    }
    match cpualert::delete_ignore(&state.pool, id, user.id, unix_now()).await {
        Ok(true) => Redirect::to(BACK).into_response(),
        Ok(false) => error_page(
            StatusCode::NOT_FOUND,
            &user,
            "Không xóa được",
            "Không có mục này.",
            BACK.into(),
        ),
        Err(err) => internal_error(err),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn texts_and_targets() {
        assert_eq!(duration_text(40 * 60 + 59), "40 phút");
        assert_eq!(duration_text(125 * 60), "2 giờ 5 phút");
        assert_eq!(duration_text(-5), "0 phút");
        assert_eq!(parse_target("").unwrap(), None);
        assert_eq!(parse_target("tag: dev ").unwrap().as_deref(), Some("dev"));
        assert!(parse_target("machine:1").is_err());
        assert!(parse_target("tag:").is_err());
        assert!(rule_text().contains("70%"));
        assert!(rule_text().contains("90%"));
    }

    #[test]
    fn top_procs_json_is_shown() {
        let json = r#"[{"pid":4242,"name":"xmrig","exe":"/tmp/.x/xmrig","user":"www-data","cpu_pct":97.4},{"pid":1,"name":"systemd","cpu_pct":1}]"#;
        let v = proc_views(Some(json));
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].pct, "97%");
        assert!(v[0].suspicious.is_some());
        assert!(v[1].suspicious.is_none());
        assert!(proc_views(None).is_empty());
        assert!(proc_views(Some("not json")).is_empty());
    }
}
