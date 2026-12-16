//! Xuất CSV (danh sách máy, kết quả tìm phần mềm) để kiểm kê, báo cáo
//! license. Tự viết vì định dạng đơn giản, không thêm crate.

use axum::http::header;
use axum::response::{IntoResponse, Response};

/// Một ô CSV: bọc ngoặc kép khi cần, nhân đôi ngoặc kép bên trong. Ô bắt đầu
/// bằng `=`, `+`, `-`, `@`, tab hoặc CR được thêm dấu `'` phía trước để Excel
/// không hiểu là công thức (dữ liệu như hostname, tên gói do máy trạm gửi).
pub fn cell(value: &str) -> String {
    let guarded = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{value}")
    } else {
        value.to_owned()
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

/// Dựng nội dung CSV (CRLF, có BOM UTF-8 để Excel đọc đúng tiếng Việt).
pub fn build<I, R>(header_row: &[&str], rows: I) -> String
where
    I: IntoIterator<Item = R>,
    R: IntoIterator<Item = String>,
{
    let mut out = String::from("\u{feff}");
    let head: Vec<String> = header_row.iter().map(|h| cell(h)).collect();
    out.push_str(&head.join(","));
    out.push_str("\r\n");
    for row in rows {
        let cells: Vec<String> = row.into_iter().map(|c| cell(&c)).collect();
        out.push_str(&cells.join(","));
        out.push_str("\r\n");
    }
    out
}

/// Trả file CSV để tải về với tên `filename` (chỉ ký tự ASCII an toàn).
pub fn response(filename: &str, body: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        body,
    )
        .into_response()
}

/// Tên file kèm ngày UTC, ví dụ `may-2026-12-16.csv`.
pub fn dated_name(prefix: &str, now: i64) -> String {
    let date = time::OffsetDateTime::from_unix_timestamp(now)
        .map(|d| format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day()))
        .unwrap_or_default();
    format!("{prefix}-{date}.csv")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cells_are_quoted_and_formulas_neutralised() {
        assert_eq!(cell("ws-01"), "ws-01");
        assert_eq!(cell("a,b"), "\"a,b\"");
        assert_eq!(cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(cell("line\nbreak"), "\"line\nbreak\"");
        assert_eq!(cell("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(cell("-1"), "'-1");
        assert_eq!(cell("@cmd"), "'@cmd");
        let csv = build(&["a", "b"], vec![vec!["1".to_owned(), "x,y".to_owned()]]);
        assert_eq!(csv, "\u{feff}a,b\r\n1,\"x,y\"\r\n");
        assert_eq!(dated_name("may", 1_765_800_000), "may-2025-12-15.csv");
    }
}
