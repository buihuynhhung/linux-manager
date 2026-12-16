//! Tìm máy theo tên phần mềm: so tiền tố (hoặc đúng tên) trên `packages.name`
//! để dùng được index `packages_name`.

use askama::Template;
use axum::extract::{Query, State};
use axum::response::Response;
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
    let low = tpl.query.clone();
    let high = if exact {
        // Tên gói không chứa NUL, nên chỉ đúng `q` nằm trong [q, q + "\0").
        format!("{low}\0")
    } else {
        prefix_upper_bound(&low)
    };
    let limit = RESULT_LIMIT + 1;
    let result = async {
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
        Ok::<_, sqlx::Error>((rows, machines))
    };
    let (rows, machines) = match result.await {
        Ok(v) => v,
        Err(err) => return internal_error(err),
    };
    tpl.truncated = rows.len() as i64 > RESULT_LIMIT;
    tpl.machines = machines;
    tpl.rows = rows
        .into_iter()
        .take(usize::try_from(RESULT_LIMIT).unwrap_or(usize::MAX))
        .map(|r| SoftwareRow {
            name: r.name,
            version: r.version,
            source: r.source,
            machine_id: r.machine_id,
            hostname: r.hostname,
            online: r.online != 0,
        })
        .collect();
    render(tpl)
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
