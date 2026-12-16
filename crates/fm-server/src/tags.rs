//! Tag của máy (phòng ban, vị trí…), lưu ở `machines.tags` dạng mảng JSON.

use sqlx::SqlitePool;

use crate::audit::{self, Actor};

/// Số tag tối đa của một máy.
pub const MAX_TAGS: usize = 10;
/// Độ dài tối đa của một tag, tính bằng ký tự.
pub const MAX_TAG_CHARS: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TagError {
    #[error("tối đa {MAX_TAGS} tag")]
    TooMany,
    #[error("mỗi tag tối đa {MAX_TAG_CHARS} ký tự")]
    TooLong,
    #[error("tag không được chứa ký tự điều khiển")]
    Control,
}

/// Một tag đã chuẩn hóa: bỏ khoảng trắng hai đầu, gộp khoảng trắng giữa.
/// Trả `None` nếu rỗng.
pub fn normalize(raw: &str) -> Result<Option<String>, TagError> {
    if raw.chars().any(char::is_control) {
        return Err(TagError::Control);
    }
    let tag = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if tag.is_empty() {
        return Ok(None);
    }
    if tag.chars().count() > MAX_TAG_CHARS {
        return Err(TagError::TooLong);
    }
    Ok(Some(tag))
}

/// Danh sách tag từ ô nhập, cách nhau bằng dấu phẩy. Tag trùng (không phân
/// biệt hoa thường) chỉ giữ lần đầu; giữ nguyên thứ tự nhập.
pub fn parse_list(input: &str) -> Result<Vec<String>, TagError> {
    let mut out: Vec<String> = Vec::new();
    for raw in input.split(',') {
        let Some(tag) = normalize(raw)? else {
            continue;
        };
        if out.iter().any(|t| t.to_lowercase() == tag.to_lowercase()) {
            continue;
        }
        if out.len() == MAX_TAGS {
            return Err(TagError::TooMany);
        }
        out.push(tag);
    }
    Ok(out)
}

/// Đọc tag từ cột `machines.tags`; JSON hỏng thì coi như không có tag.
pub fn from_json(machine_id: i64, json: &str) -> Vec<String> {
    serde_json::from_str(json).unwrap_or_else(|err| {
        tracing::warn!(machine_id, error = %err, "invalid tags JSON in database");
        Vec::new()
    })
}

/// Ghi tag mới cho máy (chưa thu hồi) và `machine.tags` vào `audit_log` trong
/// một transaction. Trả `false` nếu không có máy đó.
pub async fn set(
    pool: &SqlitePool,
    machine_id: i64,
    tags: &[String],
    actor: Actor,
    now: i64,
) -> anyhow::Result<bool> {
    let mut tx = pool.begin().await?;
    let Some(old) = sqlx::query_scalar!(
        "SELECT tags FROM machines WHERE id = ? AND cert_fingerprint IS NOT NULL",
        machine_id
    )
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(false);
    };
    let json = serde_json::to_string(tags)?;
    sqlx::query!(
        "UPDATE machines SET tags = ? WHERE id = ?",
        json,
        machine_id
    )
    .execute(&mut *tx)
    .await?;
    let target = format!("machine:{machine_id}");
    audit::record(
        &mut tx,
        now,
        actor,
        "machine.tags",
        Some(&target),
        &serde_json::json!({ "old": from_json(machine_id, &old), "new": tags }),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_is_trimmed_deduplicated_and_limited() {
        assert_eq!(
            parse_list(" Kế toán ,  Tầng   3,,kế toán, Tầng 3 "),
            Ok(vec!["Kế toán".to_owned(), "Tầng 3".to_owned()])
        );
        assert_eq!(parse_list(""), Ok(vec![]));
        assert_eq!(parse_list(" , ,"), Ok(vec![]));
        let many = (0..11)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(parse_list(&many), Err(TagError::TooMany));
        let ten = (0..10)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(parse_list(&ten).map(|t| t.len()), Ok(10));
        assert_eq!(parse_list(&"á".repeat(40)).map(|t| t.len()), Ok(1));
        assert_eq!(parse_list(&"á".repeat(41)), Err(TagError::TooLong));
        assert_eq!(parse_list("a\u{7}b"), Err(TagError::Control));
        assert_eq!(parse_list("a\nb"), Err(TagError::Control));
    }
}
