//! Danh sách máy, chi tiết máy, tìm phần mềm, và SSE báo thay đổi.

use std::convert::Infallible;
use std::net::IpAddr;
use std::time::Duration;

use askama::Template;
use axum::Form;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Redirect, Response};
use fm_proto::{DiskUsage, Hardware, NetIface, OsInfo};
use futures_util::{Stream, StreamExt};
use serde::Deserialize;
use tokio::sync::broadcast::error::RecvError;

use super::session::AuthUser;
use super::{WebState, internal_error};
use crate::audit::Actor;
use crate::unix_now;

/// Thời điểm hiển thị: `iso` cho `<time datetime>` (trình duyệt đổi sang giờ
/// địa phương), `text` là bản UTC dùng khi không có JavaScript.
#[derive(Debug, Clone)]
pub struct TimeView {
    pub iso: String,
    pub text: String,
}

pub(crate) fn time_view(ts: i64) -> Option<TimeView> {
    let dt = time::OffsetDateTime::from_unix_timestamp(ts).ok()?;
    let iso = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    );
    let text = format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute()
    );
    Some(TimeView { iso, text })
}

fn fmt_bytes(n: i64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn fmt_uptime(secs: i64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3600;
    let minutes = (secs % 3600) / 60;
    if days > 0 {
        format!("{days} ngày {hours} giờ")
    } else if hours > 0 {
        format!("{hours} giờ {minutes} phút")
    } else {
        format!("{minutes} phút")
    }
}

/// Một dòng trong danh sách máy.
#[derive(Debug, Clone)]
pub struct MachineRow {
    pub id: i64,
    pub hostname: String,
    pub online: bool,
    pub last_seen: Option<TimeView>,
    pub os: String,
    pub has_inventory: bool,
    pub updates: i64,
    pub security: i64,
    pub reboot: bool,
    pub tags: Vec<String>,
}

/// Bộ lọc danh sách máy (`?status=online|offline&tag=…`). Giá trị lạ hoặc quá
/// dài bị bỏ qua (coi như không lọc).
#[derive(Debug, Default, Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    status: String,
    #[serde(default)]
    tag: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub online: Option<bool>,
    pub tag: Option<String>,
}

impl Filter {
    pub fn from_query(q: &ListQuery) -> Self {
        let online = match q.status.as_str() {
            "online" => Some(true),
            "offline" => Some(false),
            _ => None,
        };
        let tag = crate::tags::normalize(&q.tag).ok().flatten();
        Self { online, tag }
    }

    pub fn status(&self) -> &'static str {
        match self.online {
            Some(true) => "online",
            Some(false) => "offline",
            None => "",
        }
    }

    /// Chuỗi truy vấn (kèm `?`, hoặc rỗng) để giữ bộ lọc trong đường dẫn.
    pub fn query_string(&self) -> String {
        let mut parts = Vec::new();
        if self.online.is_some() {
            parts.push(format!("status={}", self.status()));
        }
        if let Some(tag) = &self.tag {
            parts.push(format!("tag={}", percent_encode(tag)));
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!("?{}", parts.join("&"))
        }
    }
}

/// Mã hóa một giá trị cho chuỗi truy vấn URL.
pub(crate) fn percent_encode(s: &str) -> String {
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

#[derive(Template)]
#[template(path = "machines.html")]
struct ListTpl {
    user: super::session::Nav,
    rows: Vec<MachineRow>,
    online_count: usize,
    total: i64,
    all_tags: Vec<String>,
    filter_status: &'static str,
    filter_tag: String,
    filtered: bool,
    qs: String,
    is_admin: bool,
}

#[derive(Template)]
#[template(path = "machine_row.html")]
struct RowTpl {
    row: MachineRow,
    qs: String,
    is_admin: bool,
}

pub(crate) fn render(tpl: impl Template) -> Response {
    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(err) => internal_error(err),
    }
}

async fn query_rows(
    state: &WebState,
    only: Option<i64>,
    filter: &Filter,
) -> sqlx::Result<Vec<MachineRow>> {
    let online = filter.online.map(i64::from);
    let tag = filter.tag.as_deref();
    let rows = sqlx::query!(
        r#"SELECT m.id AS "id!", m.hostname, m.online, m.last_seen, m.tags,
                  json_extract(i.os_json, '$.pretty_name') AS "os?: String",
                  i.updates_count AS "updates?", i.security_updates AS "security?",
                  i.reboot_required AS "reboot?"
           FROM machines m LEFT JOIN inventory i ON i.machine_id = m.id
           WHERE m.cert_fingerprint IS NOT NULL AND (? IS NULL OR m.id = ?)
             AND (? IS NULL OR m.online = ?)
             AND (? IS NULL OR EXISTS (SELECT 1 FROM json_each(m.tags) t WHERE t.value = ?))
           ORDER BY m.hostname COLLATE NOCASE, m.id"#,
        only,
        only,
        online,
        online,
        tag,
        tag,
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| MachineRow {
            id: r.id,
            hostname: r.hostname,
            online: r.online != 0,
            last_seen: r.last_seen.and_then(time_view),
            has_inventory: r.updates.is_some(),
            os: r.os.unwrap_or_default(),
            updates: r.updates.unwrap_or(0),
            security: r.security.unwrap_or(0),
            reboot: r.reboot.unwrap_or(0) != 0,
            tags: crate::tags::from_json(r.id, &r.tags),
        })
        .collect())
}

/// Mọi tag đang dùng (cho bộ lọc), sắp theo tên. Dưới 50 máy nên gom ở Rust
/// (macro của sqlx không suy được kiểu cột của `json_each`).
async fn all_tags(state: &WebState) -> sqlx::Result<Vec<String>> {
    let rows = sqlx::query!(
        r#"SELECT id AS "id!", tags FROM machines WHERE cert_fingerprint IS NOT NULL"#
    )
    .fetch_all(&state.pool)
    .await?;
    let mut tags: Vec<String> = rows
        .into_iter()
        .flat_map(|r| crate::tags::from_json(r.id, &r.tags))
        .collect();
    tags.sort();
    tags.dedup();
    Ok(tags)
}

pub async fn list(
    user: AuthUser,
    State(state): State<WebState>,
    Query(q): Query<ListQuery>,
) -> Response {
    let filter = Filter::from_query(&q);
    let load = async {
        let rows = query_rows(&state, None, &filter).await?;
        let total =
            sqlx::query_scalar!("SELECT COUNT(*) FROM machines WHERE cert_fingerprint IS NOT NULL")
                .fetch_one(&state.pool)
                .await?;
        let tags = all_tags(&state).await?;
        Ok::<_, sqlx::Error>((rows, total, tags))
    };
    match load.await {
        Ok((rows, total, all_tags)) => render(ListTpl {
            is_admin: user.is_admin(),
            user: user.nav(),
            online_count: rows.iter().filter(|r| r.online).count(),
            rows,
            total,
            all_tags,
            filter_status: filter.status(),
            filtered: filter != Filter::default(),
            qs: filter.query_string(),
            filter_tag: filter.tag.unwrap_or_default(),
        }),
        Err(err) => internal_error(err),
    }
}

/// Một dòng (htmx tải lại khi có sự kiện SSE). Dòng không còn khớp bộ lọc
/// (hoặc máy bị thu hồi) trả về rỗng để bỏ khỏi bảng.
pub async fn row(
    user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
    Query(q): Query<ListQuery>,
) -> Response {
    let filter = Filter::from_query(&q);
    match query_rows(&state, Some(id), &filter).await {
        Ok(mut rows) => match rows.pop() {
            Some(row) => render(RowTpl {
                row,
                is_admin: user.is_admin(),
                qs: filter.query_string(),
            }),
            None => Html("").into_response(),
        },
        Err(err) => internal_error(err),
    }
}

#[derive(Debug, Clone)]
pub struct StatusView {
    pub id: i64,
    pub online: bool,
    pub last_seen: Option<TimeView>,
}

#[derive(Template)]
#[template(path = "machine_status.html")]
struct StatusTpl {
    status: StatusView,
}

#[derive(Debug, Clone)]
pub struct DiskView {
    pub mount: String,
    pub used: String,
    pub total: String,
    pub pct: u64,
}

/// Số liệu từ heartbeat gần nhất.
#[derive(Debug, Clone)]
pub struct LiveView {
    pub cpu_pct: String,
    pub mem: String,
    pub disks: Vec<DiskView>,
    pub uptime: String,
    pub ips: Vec<String>,
    pub users: Vec<String>,
    pub updated_at: Option<TimeView>,
}

#[derive(Debug, Clone)]
pub struct InventoryView {
    pub hw: Option<Hardware>,
    pub mem_total: String,
    pub os: Option<OsInfo>,
    pub network: Vec<NetIface>,
    pub updates: i64,
    pub security: i64,
    pub reboot: bool,
    pub collected_at: Option<TimeView>,
}

#[derive(Debug, Clone)]
pub struct PackageView {
    pub name: String,
    pub version: String,
    pub source: String,
}

#[derive(Template)]
#[template(path = "packages.html")]
struct PackagesTpl {
    packages: Vec<PackageView>,
    total: i64,
    query: String,
    truncated: bool,
}

#[derive(Template)]
#[template(path = "machine.html")]
struct DetailTpl {
    user: super::session::Nav,
    is_admin: bool,
    hostname: String,
    agent_version: String,
    enrolled_at: Option<TimeView>,
    tags: Vec<String>,
    tags_text: String,
    status: StatusView,
    live: Option<LiveView>,
    inv: Option<InventoryView>,
    packages: PackagesTpl,
    recent: super::commands::RecentTpl,
}

fn parse_json<T: serde::de::DeserializeOwned>(id: i64, what: &str, json: &str) -> Option<T> {
    match serde_json::from_str(json) {
        Ok(v) => Some(v),
        Err(err) => {
            tracing::warn!(machine_id = id, what, error = %err, "invalid JSON in database");
            None
        }
    }
}

pub(crate) async fn query_status(state: &WebState, id: i64) -> sqlx::Result<Option<StatusView>> {
    let row = sqlx::query!(
        "SELECT online, last_seen FROM machines WHERE id = ? AND cert_fingerprint IS NOT NULL",
        id
    )
    .fetch_optional(&state.pool)
    .await?;
    Ok(row.map(|r| StatusView {
        id,
        online: r.online != 0,
        last_seen: r.last_seen.and_then(time_view),
    }))
}

pub async fn status(
    _user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
) -> Response {
    match query_status(&state, id).await {
        Ok(Some(status)) => render(StatusTpl { status }),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => internal_error(err),
    }
}

/// Giới hạn số gói hiện một lần; ô tìm kiếm để thu hẹp.
const PACKAGE_LIMIT: i64 = 2000;
const QUERY_MAX_CHARS: usize = 100;

async fn query_packages(state: &WebState, id: i64, q: &str) -> sqlx::Result<PackagesTpl> {
    let q: String = q.trim().chars().take(QUERY_MAX_CHARS).collect();
    // Thoát ký tự đặc biệt của LIKE.
    let escaped = q
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    let pattern = format!("%{escaped}%");
    let limit = PACKAGE_LIMIT + 1;
    let mut rows = sqlx::query!(
        r"SELECT name, version, source FROM packages
          WHERE machine_id = ? AND name LIKE ? ESCAPE '\'
          ORDER BY name, source LIMIT ?",
        id,
        pattern,
        limit
    )
    .fetch_all(&state.pool)
    .await?;
    let total = sqlx::query_scalar!("SELECT COUNT(*) FROM packages WHERE machine_id = ?", id)
        .fetch_one(&state.pool)
        .await?;
    let truncated = rows.len() as i64 > PACKAGE_LIMIT;
    rows.truncate(usize::try_from(PACKAGE_LIMIT).unwrap_or(usize::MAX));
    Ok(PackagesTpl {
        packages: rows
            .into_iter()
            .map(|r| PackageView {
                name: r.name,
                version: r.version,
                source: r.source,
            })
            .collect(),
        total,
        query: q,
        truncated,
    })
}

#[derive(Deserialize)]
pub struct PackageQuery {
    #[serde(default)]
    q: String,
}

pub async fn packages(
    _user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
    Query(query): Query<PackageQuery>,
) -> Response {
    match query_status(&state, id).await {
        Ok(Some(_)) => {}
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(err) => return internal_error(err),
    }
    match query_packages(&state, id, &query.q).await {
        Ok(tpl) => render(tpl),
        Err(err) => internal_error(err),
    }
}

pub async fn detail(
    user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
) -> Response {
    match load_detail(&state, id, user.nav(), user.is_admin()).await {
        Ok(Some(tpl)) => render(tpl),
        Ok(None) => (StatusCode::NOT_FOUND, Html("Không có máy này.")).into_response(),
        Err(err) => internal_error(err),
    }
}

async fn load_detail(
    state: &WebState,
    id: i64,
    user: super::session::Nav,
    is_admin: bool,
) -> anyhow::Result<Option<DetailTpl>> {
    let Some(m) = sqlx::query!(
        "SELECT hostname, agent_version, enrolled_at, tags FROM machines
         WHERE id = ? AND cert_fingerprint IS NOT NULL",
        id
    )
    .fetch_optional(&state.pool)
    .await?
    else {
        return Ok(None);
    };
    let Some(status) = query_status(state, id).await? else {
        return Ok(None);
    };

    let live = sqlx::query!(
        "SELECT cpu_pct, mem_used, mem_total, disk_json, uptime, ips_json,
                logged_users_json, updated_at
         FROM machine_state WHERE machine_id = ?",
        id
    )
    .fetch_optional(&state.pool)
    .await?
    .map(|s| {
        let disks: Vec<DiskUsage> = parse_json(id, "disk_json", &s.disk_json).unwrap_or_default();
        let ips: Vec<IpAddr> = parse_json(id, "ips_json", &s.ips_json).unwrap_or_default();
        LiveView {
            cpu_pct: format!("{:.0}%", s.cpu_pct),
            mem: format!("{} / {}", fmt_bytes(s.mem_used), fmt_bytes(s.mem_total)),
            disks: disks
                .into_iter()
                .map(|d| DiskView {
                    pct: d.used.saturating_mul(100).checked_div(d.total).unwrap_or(0),
                    used: fmt_bytes(i64::try_from(d.used).unwrap_or(i64::MAX)),
                    total: fmt_bytes(i64::try_from(d.total).unwrap_or(i64::MAX)),
                    mount: d.mount,
                })
                .collect(),
            uptime: fmt_uptime(s.uptime),
            ips: ips.iter().map(ToString::to_string).collect(),
            users: parse_json(id, "logged_users_json", &s.logged_users_json).unwrap_or_default(),
            updated_at: time_view(s.updated_at),
        }
    });

    let inv = sqlx::query!(
        "SELECT hw_json, os_json, net_json, updates_count, security_updates,
                reboot_required, collected_at
         FROM inventory WHERE machine_id = ?",
        id
    )
    .fetch_optional(&state.pool)
    .await?
    .map(|i| {
        let hw: Option<Hardware> = parse_json(id, "hw_json", &i.hw_json);
        InventoryView {
            mem_total: hw
                .as_ref()
                .map(|h| fmt_bytes(i64::try_from(h.mem_total).unwrap_or(i64::MAX)))
                .unwrap_or_default(),
            hw,
            os: parse_json(id, "os_json", &i.os_json),
            network: parse_json(id, "net_json", &i.net_json).unwrap_or_default(),
            updates: i.updates_count,
            security: i.security_updates,
            reboot: i.reboot_required != 0,
            collected_at: time_view(i.collected_at),
        }
    });

    let tags = crate::tags::from_json(id, &m.tags);
    Ok(Some(DetailTpl {
        user,
        is_admin,
        tags_text: tags.join(", "),
        tags,
        hostname: m.hostname,
        agent_version: m.agent_version.unwrap_or_default(),
        enrolled_at: time_view(m.enrolled_at),
        status,
        live,
        inv,
        packages: query_packages(state, id, "").await?,
        recent: super::commands::recent_tpl(state, id).await?,
    }))
}

#[derive(Deserialize)]
pub struct TagsForm {
    #[serde(default)]
    tags: String,
}

/// Đặt tag cho máy (chỉ admin), ghi `machine.tags` vào audit.
pub async fn set_tags(
    user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
    Form(form): Form<TagsForm>,
) -> Response {
    let back = format!("/machines/{id}");
    let fail = |status, text: &str| {
        super::commands::error_page(status, &user, "Không lưu được tag", text, back.clone())
    };
    if !user.is_admin() {
        return fail(
            StatusCode::FORBIDDEN,
            "Tài khoản này chỉ được xem, không được sửa tag.",
        );
    }
    let tags = match crate::tags::parse_list(&form.tags) {
        Ok(t) => t,
        Err(err) => {
            return fail(
                StatusCode::BAD_REQUEST,
                &format!("Tag không hợp lệ: {err}."),
            );
        }
    };
    match crate::tags::set(&state.pool, id, &tags, Actor::User(user.id), unix_now()).await {
        Ok(true) => {
            state.store.notify(id);
            Redirect::to(&back).into_response()
        }
        Ok(false) => (StatusCode::NOT_FOUND, Html("Không có máy này.")).into_response(),
        Err(err) => internal_error(err),
    }
}

#[derive(Deserialize)]
pub struct RevokeForm {
    #[serde(default)]
    confirm: String,
}

#[derive(Template)]
#[template(path = "revoke_confirm.html")]
struct RevokeConfirmTpl {
    user: super::session::Nav,
    machine_id: i64,
    hostname: String,
}

/// Thu hồi máy (chỉ admin, xác nhận lần hai): agent bị ngắt và không nối lại
/// được; ghi `machine.revoke` vào audit.
pub async fn revoke(
    user: AuthUser,
    State(state): State<WebState>,
    Path(id): Path<i64>,
    Form(form): Form<RevokeForm>,
) -> Response {
    let back = format!("/machines/{id}");
    if !user.is_admin() {
        return super::commands::error_page(
            StatusCode::FORBIDDEN,
            &user,
            "Không thu hồi được máy",
            "Tài khoản này chỉ được xem, không được thu hồi máy.",
            back,
        );
    }
    if form.confirm != "1" {
        let hostname = match sqlx::query_scalar!(
            "SELECT hostname FROM machines WHERE id = ? AND cert_fingerprint IS NOT NULL",
            id
        )
        .fetch_optional(&state.pool)
        .await
        {
            Ok(Some(h)) => h,
            Ok(None) => return (StatusCode::NOT_FOUND, Html("Không có máy này.")).into_response(),
            Err(err) => return internal_error(err),
        };
        return render(RevokeConfirmTpl {
            user: user.nav(),
            machine_id: id,
            hostname,
        });
    }
    match crate::revoke::revoke(&state.pool, id, Actor::User(user.id), unix_now()).await {
        Ok(Some(_)) => {
            state.registry.disconnect(id);
            state.store.notify(id);
            Redirect::to("/").into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, Html("Không có máy này.")).into_response(),
        Err(err) => internal_error(err),
    }
}

/// Server-Sent Events: `machine` mang `machine_id` vừa đổi trạng thái hoặc
/// inventory; `reload` khi trình duyệt tụt lại quá xa (bỏ lỡ sự kiện).
/// Luồng tự đóng khi session hết hạn.
pub async fn events(
    user: AuthUser,
    State(state): State<WebState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.store.subscribe();
    let remaining = u64::try_from(user.expires_at - unix_now()).unwrap_or(0);
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        let event = match rx.recv().await {
            Ok(id) => Event::default().event("machine").data(id.to_string()),
            Err(RecvError::Lagged(_)) => Event::default().event("reload").data("lagged"),
            Err(RecvError::Closed) => return None,
        };
        Some((Ok(event), rx))
    })
    .take_until(tokio::time::sleep(Duration::from_secs(remaining)));
    Sse::new(stream).keep_alive(KeepAlive::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(16_314_560 * 1024), "15.6 GiB");
        assert_eq!(fmt_uptime(59), "0 phút");
        assert_eq!(fmt_uptime(3 * 3600 + 120), "3 giờ 2 phút");
        assert_eq!(fmt_uptime(2 * 86_400 + 3600), "2 ngày 1 giờ");
        let t = time_view(1_765_800_000).unwrap();
        assert_eq!(t.iso, "2025-12-15T12:00:00Z");
        assert_eq!(t.text, "2025-12-15 12:00 UTC");
    }
}
