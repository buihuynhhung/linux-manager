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

/// Đĩa dùng quá mức này (%) thì máy cần chú ý.
pub const DISK_WARN_PCT: u64 = 90;
/// Offline quá chừng này thì máy cần chú ý (máy ở xa lâu không nối VPN).
pub const STALE_SECS: i64 = 7 * 86_400;

/// Một dòng trong danh sách máy.
#[derive(Debug, Clone)]
pub struct MachineRow {
    pub id: i64,
    pub hostname: String,
    pub online: bool,
    pub last_seen: Option<TimeView>,
    pub last_seen_ts: Option<i64>,
    pub os: String,
    pub has_inventory: bool,
    pub updates: i64,
    pub security: i64,
    pub reboot: bool,
    pub tags: Vec<String>,
    pub ips: Vec<String>,
    /// Phần trăm dùng của đĩa đầy nhất (theo heartbeat gần nhất).
    pub disk_pct: Option<u64>,
    /// Agent cũ hơn bản đã ký mà server đang phát.
    pub agent_outdated: bool,
    /// Offline quá [`STALE_SECS`].
    pub stale: bool,
    /// Cảnh báo CPU đang mở hoặc chưa ai xem.
    pub cpu_alert: Option<super::alerts::AlertBadge>,
}

impl MachineRow {
    pub fn disk_warn(&self) -> bool {
        self.disk_pct.is_some_and(|p| p >= DISK_WARN_PCT)
    }

    /// Có bản vá bảo mật, cần khởi động lại, đĩa gần đầy, agent cũ, offline
    /// lâu hoặc có cảnh báo CPU chưa xem.
    pub fn needs_attention(&self) -> bool {
        self.security > 0
            || self.reboot
            || self.disk_warn()
            || self.agent_outdated
            || self.stale
            || self.cpu_alert.is_some()
    }
}

/// Bộ lọc danh sách máy (`?status=online|offline&tag=…&need=…&q=…&sort=…`).
/// Giá trị lạ hoặc quá dài bị bỏ qua (coi như không lọc).
#[derive(Debug, Default, Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    status: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    need: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    sort: String,
}

/// Lọc nhanh theo việc cần làm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    Security,
    Reboot,
    Attention,
}

impl Need {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "security" => Some(Self::Security),
            "reboot" => Some(Self::Reboot),
            "attention" => Some(Self::Attention),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::Reboot => "reboot",
            Self::Attention => "attention",
        }
    }
}

/// Thứ tự danh sách máy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Sort {
    #[default]
    Name,
    /// Liên lạc gần nhất trước (online đứng đầu).
    Seen,
    /// Nhiều bản cập nhật (bảo mật trước) đứng đầu.
    Updates,
}

impl Sort {
    fn parse(s: &str) -> Self {
        match s {
            "seen" => Self::Seen,
            "updates" => Self::Updates,
            _ => Self::Name,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Seen => "seen",
            Self::Updates => "updates",
        }
    }

    fn apply(self, rows: &mut [MachineRow]) {
        match self {
            // SQL đã sắp theo tên.
            Self::Name => {}
            Self::Seen => rows.sort_by_key(|r| std::cmp::Reverse((r.online, r.last_seen_ts))),
            Self::Updates => rows.sort_by_key(|r| std::cmp::Reverse((r.security, r.updates))),
        }
    }
}

/// Ô tìm theo tên máy hoặc IP: tối đa 100 ký tự, so không phân biệt hoa thường.
const SEARCH_MAX_CHARS: usize = 100;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub online: Option<bool>,
    pub tag: Option<String>,
    pub need: Option<Need>,
    /// Chuỗi tìm (đã bỏ khoảng trắng hai đầu, chữ thường).
    pub q: Option<String>,
}

impl Filter {
    pub fn from_query(q: &ListQuery) -> Self {
        let online = match q.status.as_str() {
            "online" => Some(true),
            "offline" => Some(false),
            _ => None,
        };
        let tag = crate::tags::normalize(&q.tag).ok().flatten();
        let search: String = q.q.trim().chars().take(SEARCH_MAX_CHARS).collect();
        let search = search.to_lowercase();
        Self {
            online,
            tag,
            need: Need::parse(&q.need),
            q: (!search.is_empty()).then_some(search),
        }
    }

    pub fn status(&self) -> &'static str {
        match self.online {
            Some(true) => "online",
            Some(false) => "offline",
            None => "",
        }
    }

    pub fn need_str(&self) -> &'static str {
        self.need.map_or("", Need::as_str)
    }

    /// Dòng có khớp bộ lọc không. Trạng thái và tag đã lọc trong SQL; kiểm
    /// lại ở đây để danh sách (lọc ở Rust trên toàn bộ máy) cũng đúng.
    pub fn matches(&self, row: &MachineRow) -> bool {
        if self.online.is_some_and(|o| o != row.online) {
            return false;
        }
        if let Some(tag) = &self.tag
            && !row.tags.iter().any(|t| t == tag)
        {
            return false;
        }
        let need_ok = match self.need {
            None => true,
            Some(Need::Security) => row.security > 0,
            Some(Need::Reboot) => row.reboot,
            Some(Need::Attention) => row.needs_attention(),
        };
        if !need_ok {
            return false;
        }
        match &self.q {
            None => true,
            Some(q) => {
                row.hostname.to_lowercase().contains(q.as_str())
                    || row.ips.iter().any(|ip| ip.contains(q.as_str()))
            }
        }
    }

    /// Các cặp `khóa=giá trị` của bộ lọc (đã mã hóa URL).
    fn parts(&self) -> Vec<String> {
        let mut parts = Vec::new();
        if self.online.is_some() {
            parts.push(format!("status={}", self.status()));
        }
        if let Some(tag) = &self.tag {
            parts.push(format!("tag={}", percent_encode(tag)));
        }
        if let Some(need) = self.need {
            parts.push(format!("need={}", need.as_str()));
        }
        if let Some(q) = &self.q {
            parts.push(format!("q={}", percent_encode(q)));
        }
        parts
    }

    /// Chuỗi truy vấn (kèm `?`, hoặc rỗng) để giữ bộ lọc trong đường dẫn.
    pub fn query_string(&self) -> String {
        let parts = self.parts();
        if parts.is_empty() {
            String::new()
        } else {
            format!("?{}", parts.join("&"))
        }
    }

    /// Tiền tố để thêm `sort=…`: `?` hoặc `?status=online&`.
    pub fn sort_prefix(&self) -> String {
        let mut s = String::from("?");
        for p in self.parts() {
            s.push_str(&p);
            s.push('&');
        }
        s
    }
}

/// Số máy theo từng nhóm, cho các thẻ tóm tắt đầu trang.
#[derive(Debug, Clone, Default)]
pub struct Summary {
    pub total: usize,
    pub online: usize,
    pub security: usize,
    pub reboot: usize,
    pub attention: usize,
}

impl Summary {
    fn of(rows: &[MachineRow]) -> Self {
        Self {
            total: rows.len(),
            online: rows.iter().filter(|r| r.online).count(),
            security: rows.iter().filter(|r| r.security > 0).count(),
            reboot: rows.iter().filter(|r| r.reboot).count(),
            attention: rows.iter().filter(|r| r.needs_attention()).count(),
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
    summary: Summary,
    all_tags: Vec<String>,
    filter_status: &'static str,
    filter_tag: String,
    filter_need: &'static str,
    filter_q: String,
    sort: &'static str,
    sort_prefix: String,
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
        r#"SELECT m.id AS "id!", m.hostname, m.online, m.last_seen, m.tags, m.agent_version,
                  json_extract(i.os_json, '$.pretty_name') AS "os?: String",
                  i.updates_count AS "updates?", i.security_updates AS "security?",
                  i.reboot_required AS "reboot?",
                  s.disk_json AS "disk_json?", s.ips_json AS "ips_json?"
           FROM machines m
           LEFT JOIN inventory i ON i.machine_id = m.id
           LEFT JOIN machine_state s ON s.machine_id = m.id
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
    let latest = state.package.as_ref().and_then(|p| p.version());
    let now = unix_now();
    let mut badges = super::alerts::attention_badges(state).await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let online = r.online != 0;
            let disks: Vec<DiskUsage> = r
                .disk_json
                .as_deref()
                .and_then(|j| parse_json(r.id, "disk_json", j))
                .unwrap_or_default();
            let ips: Vec<IpAddr> = r
                .ips_json
                .as_deref()
                .and_then(|j| parse_json(r.id, "ips_json", j))
                .unwrap_or_default();
            let agent_outdated = match (&latest, r.agent_version.as_deref()) {
                (Some(latest), Some(v)) => v
                    .parse::<fm_proto::AgentVersion>()
                    .is_ok_and(|v| v < *latest),
                _ => false,
            };
            MachineRow {
                id: r.id,
                hostname: r.hostname,
                online,
                last_seen: r.last_seen.and_then(time_view),
                last_seen_ts: r.last_seen,
                has_inventory: r.updates.is_some(),
                os: r.os.unwrap_or_default(),
                updates: r.updates.unwrap_or(0),
                security: r.security.unwrap_or(0),
                reboot: r.reboot.unwrap_or(0) != 0,
                tags: crate::tags::from_json(r.id, &r.tags),
                ips: ips.iter().map(ToString::to_string).collect(),
                disk_pct: disks
                    .iter()
                    .filter_map(|d| d.used.saturating_mul(100).checked_div(d.total))
                    .max(),
                agent_outdated,
                stale: !online && r.last_seen.is_some_and(|t| now - t > STALE_SECS),
                cpu_alert: badges.remove(&r.id),
            }
        })
        .filter(|row| filter.matches(row))
        .collect())
}

/// Mọi tag đang dùng (cho bộ lọc), sắp theo tên. Dưới 50 máy nên gom ở Rust
/// (macro của sqlx không suy được kiểu cột của `json_each`).
pub(super) async fn all_tags(state: &WebState) -> sqlx::Result<Vec<String>> {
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
    let sort = Sort::parse(&q.sort);
    let load = async {
        let all = query_rows(&state, None, &Filter::default()).await?;
        let tags = all_tags(&state).await?;
        Ok::<_, sqlx::Error>((all, tags))
    };
    match load.await {
        Ok((all, all_tags)) => {
            let summary = Summary::of(&all);
            let mut rows: Vec<MachineRow> = all.into_iter().filter(|r| filter.matches(r)).collect();
            sort.apply(&mut rows);
            render(ListTpl {
                is_admin: user.is_admin(),
                user: user.nav(),
                online_count: rows.iter().filter(|r| r.online).count(),
                rows,
                summary,
                all_tags,
                filter_status: filter.status(),
                filter_need: filter.need_str(),
                filtered: filter != Filter::default(),
                qs: filter.query_string(),
                sort_prefix: filter.sort_prefix(),
                sort: sort.as_str(),
                filter_q: filter.q.clone().unwrap_or_default(),
                filter_tag: filter.tag.unwrap_or_default(),
            })
        }
        Err(err) => internal_error(err),
    }
}

/// Danh sách máy theo bộ lọc hiện tại (và thứ tự), dạng CSV.
pub async fn export_csv(
    _user: AuthUser,
    State(state): State<WebState>,
    Query(q): Query<ListQuery>,
) -> Response {
    let filter = Filter::from_query(&q);
    let mut rows = match query_rows(&state, None, &filter).await {
        Ok(r) => r,
        Err(err) => return internal_error(err),
    };
    Sort::parse(&q.sort).apply(&mut rows);
    let yes = |b: bool| if b { "có" } else { "" }.to_owned();
    let body = super::csv::build(
        &[
            "Tên máy",
            "Trạng thái",
            "Liên lạc lần cuối (UTC)",
            "IP",
            "Hệ điều hành",
            "Bản cập nhật",
            "Bản vá bảo mật",
            "Cần khởi động lại",
            "Đĩa đầy nhất (%)",
            "Agent cũ",
            "Offline lâu",
            "Cảnh báo CPU",
            "Tag",
        ],
        rows.into_iter().map(|r| {
            vec![
                r.hostname.clone(),
                if r.online { "online" } else { "offline" }.to_owned(),
                r.last_seen
                    .as_ref()
                    .map(|t| t.iso.clone())
                    .unwrap_or_default(),
                r.ips.join(" "),
                r.os.clone(),
                if r.has_inventory {
                    r.updates.to_string()
                } else {
                    String::new()
                },
                if r.has_inventory {
                    r.security.to_string()
                } else {
                    String::new()
                },
                yes(r.reboot),
                r.disk_pct.map(|p| p.to_string()).unwrap_or_default(),
                yes(r.agent_outdated),
                yes(r.stale),
                r.cpu_alert
                    .as_ref()
                    .map(|a| a.text.clone())
                    .unwrap_or_default(),
                r.tags.join(", "),
            ]
        }),
    );
    super::csv::response(&super::csv::dated_name("may", unix_now()), body)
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
    /// "Đang dùng máy", "Rảnh 20 phút"…; `None` khi agent cũ không báo.
    pub activity: Option<String>,
    /// Tiến trình ngốn CPU nhất (rỗng khi agent cũ không báo).
    pub procs: Vec<super::alerts::ProcView>,
    pub updated_at: Option<TimeView>,
}

/// Mô tả mức hoạt động của người dùng (cột `machine_state.user_activity_json`).
pub(crate) fn activity_text(json: Option<&str>) -> Option<String> {
    let a: fm_proto::UserActivity = serde_json::from_str(json?).ok()?;
    Some(match a {
        fm_proto::UserActivity::NoSession => "Không ai đăng nhập".into(),
        fm_proto::UserActivity::Active => "Đang dùng máy".into(),
        fm_proto::UserActivity::Idle { idle_s } if idle_s < 60 => {
            "Vừa rời máy (khóa màn hình hoặc không thao tác)".into()
        }
        fm_proto::UserActivity::Idle { idle_s } => {
            format!("Không thao tác {} phút", idle_s / 60)
        }
    })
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

/// Một bản cập nhật đang chờ.
#[derive(Debug, Clone)]
pub struct UpdateView {
    pub name: String,
    pub version: String,
    pub security: bool,
}

/// Số bản cập nhật tối đa hiện trên trang máy.
const UPDATE_LIMIT: i64 = 500;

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
    cpu_alerts: super::alerts::MachineAlertsTpl,
    /// Bản cập nhật đang chờ, bản vá bảo mật trước.
    updates: Vec<UpdateView>,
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
                logged_users_json, user_activity_json, top_procs_json, updated_at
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
            activity: activity_text(s.user_activity_json.as_deref()),
            procs: super::alerts::proc_views(s.top_procs_json.as_deref()),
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

    let updates = sqlx::query!(
        "SELECT name, version, security FROM pending_updates WHERE machine_id = ?
         ORDER BY security DESC, name LIMIT ?",
        id,
        UPDATE_LIMIT
    )
    .fetch_all(&state.pool)
    .await?
    .into_iter()
    .map(|u| UpdateView {
        name: u.name,
        version: u.version,
        security: u.security != 0,
    })
    .collect();

    let tags = crate::tags::from_json(id, &m.tags);
    Ok(Some(DetailTpl {
        updates,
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
        recent: super::commands::recent_tpl(state, id, is_admin).await?,
        cpu_alerts: super::alerts::machine_tpl(state, id, is_admin).await?,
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
