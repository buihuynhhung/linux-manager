//! Thu hồi máy: xóa fingerprint chứng chỉ (agent bị gateway từ chối với 403),
//! đánh dấu offline, hủy lệnh chưa tới máy, ghi `machine.revoke` vào audit.
//! Dòng `machines` được giữ lại vì `commands` và lịch sử tham chiếu tới nó.

use sqlx::SqlitePool;

use crate::audit::{self, Actor};

/// Thu hồi máy chưa thu hồi; trả hostname, hoặc `None` nếu không có máy đó.
pub async fn revoke(
    pool: &SqlitePool,
    machine_id: i64,
    actor: Actor,
    now: i64,
) -> anyhow::Result<Option<String>> {
    let mut tx = pool.begin().await?;
    let Some(m) = sqlx::query!(
        r#"SELECT hostname, cert_fingerprint AS "fp!" FROM machines
           WHERE id = ? AND cert_fingerprint IS NOT NULL"#,
        machine_id
    )
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(None);
    };
    sqlx::query!(
        "UPDATE machines SET cert_fingerprint = NULL, online = 0 WHERE id = ?",
        machine_id
    )
    .execute(&mut *tx)
    .await?;
    // Máy không bao giờ nối lại được nữa: lệnh chưa tới máy thì hết hạn ngay.
    let expired = sqlx::query!(
        "UPDATE commands SET status = 'expired', finished_at = ?
         WHERE machine_id = ? AND status IN ('pending', 'sent')",
        now,
        machine_id
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let target = format!("machine:{machine_id}");
    audit::record(
        &mut tx,
        now,
        actor,
        "machine.revoke",
        Some(&target),
        &serde_json::json!({
            "hostname": m.hostname,
            "fingerprint": m.fp,
            "expired_commands": expired,
        }),
    )
    .await?;
    tx.commit().await?;
    tracing::info!(machine_id, hostname = m.hostname, "machine revoked");
    Ok(Some(m.hostname))
}
