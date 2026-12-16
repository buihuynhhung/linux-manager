//! Tìm máy theo tên phần mềm: so tiền tố (hoặc đúng tên) trên `packages.name`
//! để dùng được index `packages_name`.

use askama::Template;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use super::machines::render;
use super::session::AuthUser;
use super::{WebState, internal_error};

/// Số dòng tối đa hiện một lần.
const RESULT_LIMIT: i64 = 500;
const QUERY_MAX_CHARS: usize = 100;

#[derive(Debug, Deserialize)]
pub struct SoftwareQuery {
    #[serde(default)]
    q: String,
    /// "1": chỉ gói đúng tên, không tính tiền tố.
    #[serde(default)]
    exact: String,
}

#[derive(Debug, Clone)]
pub struct SoftwareRow {
    pub name: String,
    pub version: String,
    pub source: String,
    pub machine_id: i64,
    pub hostname: String,
    pub online: bool,
}

#[derive(Template)]
#[template(path = "software.html")]
struct SoftwareTpl {
    user: super::session::Nav,
    query: String,
    exact: bool,
    rows: Vec<SoftwareRow>,
    machines: i64,
    truncated: bool,
    limit: i64,
}

/// Chuẩn hóa ô tìm: bỏ khoảng trắng, chữ thường (tên gói deb/snap là chữ
/// thường), tối đa 100 ký tự.
fn normalize(q: &str) -> String {
    q.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(QUERY_MAX_CHARS)
        .collect::<String>()
        .to_lowercase()
}

/// Cận trên (không tính) của mọi chuỗi bắt đầu bằng `prefix`: so sánh chuỗi
/// của SQLite theo byte UTF-8, và U+10FFFF lớn hơn mọi ký tự khác.
fn prefix_upper_bound(prefix: &str) -> String {
    format!("{prefix}\u{10FFFF}")
}

/// Kết quả tìm (tối đa `limit` dòng) và số máy khớp.
async fn find(
    state: &WebState,
    query: &str,
    exact: bool,
    limit: i64,
) -> sqlx::Result<(Vec<SoftwareRow>, i64)> {
    let low = query.to_owned();
    let high = if exact {
        // Tên gói không chứa NUL, nên chỉ đúng `q` nằm trong [q, q + "\0").
        format!("{low}\0")
    } else {
        prefix_upper_bound(&low)
    };
    let rows = sqlx::query!(
        r#"SELECT p.name, p.version, p.source, m.id AS "machine_id!", m.hostname, m.online
           FROM packages p JOIN machines m ON m.id = p.machine_id
           WHERE p.name >= ? AND p.name < ? AND m.cert_fingerprint IS NOT NULL
           ORDER BY p.name, m.hostname COLLATE NOCASE, m.id, p.source
           LIMIT ?"#,
        low,
        high,
        limit,
    )
    .fetch_all(&state.pool)
    .await?;
    let machines = sqlx::query_scalar!(
        "SELECT COUNT(DISTINCT p.machine_id)
         FROM packages p JOIN machines m ON m.id = p.machine_id
         WHERE p.name >= ? AND p.name < ? AND m.cert_fingerprint IS NOT NULL",
        low,
        high,
    )
    .fetch_one(&state.pool)
    .await?;
    let rows = rows
        .into_iter()
        .map(|r| SoftwareRow {
            name: r.name,
            version: r.version,
            source: r.source,
            machine_id: r.machine_id,
            hostname: r.hostname,
            online: r.online != 0,
        })
        .collect();
    Ok((rows, machines))
}

pub async fn search(
    user: AuthUser,
    State(state): State<WebState>,
    Query(q): Query<SoftwareQuery>,
) -> Response {
    let query = normalize(&q.q);
    let exact = q.exact == "1";
    let mut tpl = SoftwareTpl {
        user: user.nav(),
        query,
        exact,
        rows: Vec::new(),
        machines: 0,
        truncated: false,
        limit: RESULT_LIMIT,
    };
    if tpl.query.is_empty() {
        return render(tpl);
    }
    let (mut rows, machines) = match find(&state, &tpl.query, exact, RESULT_LIMIT + 1).await {
        Ok(v) => v,
        Err(err) => return internal_error(err),
    };
    tpl.truncated = rows.len() as i64 > RESULT_LIMIT;
    rows.truncate(usize::try_from(RESULT_LIMIT).unwrap_or(usize::MAX));
    tpl.machines = machines;
    tpl.rows = rows;
    render(tpl)
}

/// Số dòng tối đa của file CSV (dưới 50 máy, vài nghìn gói mỗi máy).
const CSV_LIMIT: i64 = 200_000;

/// Kết quả tìm phần mềm dạng CSV (không giới hạn 500 dòng như trang).
pub async fn export_csv(
    _user: AuthUser,
    State(state): State<WebState>,
    Query(q): Query<SoftwareQuery>,
) -> Response {
    let query = normalize(&q.q);
    if query.is_empty() {
        return (axum::http::StatusCode::BAD_REQUEST, "missing q").into_response();
    }
    let (rows, _) = match find(&state, &query, q.exact == "1", CSV_LIMIT).await {
        Ok(v) => v,
        Err(err) => return internal_error(err),
    };
    let body = super::csv::build(
        &["Gói", "Phiên bản", "Nguồn", "Máy", "Trạng thái"],
        rows.into_iter().map(|r| {
            vec![
                r.name,
                r.version,
                r.source,
                r.hostname,
                if r.online { "online" } else { "offline" }.to_owned(),
            ]
        }),
    );
    super::csv::response(&super::csv::dated_name("phan-mem", crate::unix_now()), body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_is_normalized() {
        assert_eq!(normalize("  FireFox "), "firefox");
        assert_eq!(normalize(&"a".repeat(150)).len(), 100);
        let high = prefix_upper_bound("lib");
        assert!("lib" < high.as_str());
        assert!("libreoffice-calc" < high.as_str());
        assert!("lic" > high.as_str());
    }
}
