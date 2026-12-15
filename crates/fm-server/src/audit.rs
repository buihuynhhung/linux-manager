//! Ghi `audit_log` (chỉ thêm).

use sqlx::SqliteConnection;

/// Ai thực hiện thao tác.
#[derive(Debug, Clone, Copy)]
pub enum Actor {
    /// Admin đăng nhập web (bước 1.5).
    User(i64),
    /// Lệnh CLI chạy trên server, hoặc chính hệ thống.
    System,
}

pub async fn record(
    conn: &mut SqliteConnection,
    ts: i64,
    actor: Actor,
    action: &str,
    target: Option<&str>,
    detail: &serde_json::Value,
) -> sqlx::Result<()> {
    let user_id = match actor {
        Actor::User(id) => Some(id),
        Actor::System => None,
    };
    let detail = detail.to_string();
    sqlx::query!(
        "INSERT INTO audit_log (ts, user_id, action, target, detail) VALUES (?, ?, ?, ?, ?)",
        ts,
        user_id,
        action,
        target,
        detail,
    )
    .execute(conn)
    .await?;
    Ok(())
}
