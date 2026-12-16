//! Quản lý tài khoản trang quản lý (chỉ admin): tạo, đổi vai trò, đặt lại
//! mật khẩu. Mọi thao tác ghi `audit_log`.

use sqlx::SqlitePool;

use crate::audit::{self, Actor};
use crate::auth::{self, PasswordHashing};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    Viewer,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Viewer => "viewer",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "admin" => Some(Role::Admin),
            "viewer" => Some(Role::Viewer),
            _ => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum UserError {
    #[error("tên đăng nhập chỉ gồm 1–64 ký tự chữ, số, dấu chấm, gạch dưới, gạch ngang")]
    BadUsername,
    #[error("tên đăng nhập đã có")]
    Exists,
    #[error("không có tài khoản này")]
    NotFound,
    #[error("không tự đổi vai trò hay đặt lại mật khẩu của chính mình ở đây")]
    OwnAccount,
    #[error("phải còn ít nhất một admin")]
    LastAdmin,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Tạo tài khoản với mật khẩu tạm. Tài khoản chưa có TOTP nên lần đăng nhập
/// đầu buộc đặt mật khẩu mới và quét mã. Trả (id, mật khẩu tạm); mật khẩu tạm
/// chỉ hiện cho admin một lần, không ghi log.
pub async fn create(
    pool: &SqlitePool,
    hashing: &PasswordHashing,
    username: &str,
    role: Role,
    actor: Actor,
    now: i64,
) -> Result<(i64, String), UserError> {
    if !auth::valid_username(username) {
        return Err(UserError::BadUsername);
    }
    let password = auth::temp_password()?;
    let hash = hashing.hash_async(password.clone()).await?;
    let mut tx = pool.begin().await?;
    let exists = sqlx::query_scalar!("SELECT COUNT(*) FROM users WHERE username = ?", username)
        .fetch_one(&mut *tx)
        .await?;
    if exists > 0 {
        return Err(UserError::Exists);
    }
    let role_s = role.as_str();
    let id = sqlx::query_scalar!(
        r#"INSERT INTO users (username, password_hash, role, created_at)
           VALUES (?, ?, ?, ?) RETURNING id AS "id!""#,
        username,
        hash,
        role_s,
        now
    )
    .fetch_one(&mut *tx)
    .await?;
    let target = format!("user:{id}");
    audit::record(
        &mut tx,
        now,
        actor,
        "user.create",
        Some(&target),
        &serde_json::json!({"username": username, "role": role_s}),
    )
    .await?;
    tx.commit().await?;
    Ok((id, password))
}

async fn username_role(
    tx: &mut sqlx::SqliteConnection,
    id: i64,
) -> Result<(String, String), UserError> {
    let row = sqlx::query!("SELECT username, role FROM users WHERE id = ?", id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(UserError::NotFound)?;
    Ok((row.username, row.role))
}

/// Đổi vai trò. Không tự đổi của mình, và không hạ admin cuối cùng.
/// Vai trò được đọc lại ở mỗi yêu cầu nên có hiệu lực ngay.
pub async fn set_role(
    pool: &SqlitePool,
    id: i64,
    role: Role,
    by: i64,
    now: i64,
) -> Result<(), UserError> {
    if id == by {
        return Err(UserError::OwnAccount);
    }
    let mut tx = pool.begin().await?;
    let (username, old) = username_role(&mut tx, id).await?;
    if old == role.as_str() {
        return Ok(());
    }
    if role != Role::Admin {
        let admins = sqlx::query_scalar!(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND id <> ?",
            id
        )
        .fetch_one(&mut *tx)
        .await?;
        if admins == 0 {
            return Err(UserError::LastAdmin);
        }
    }
    let role_s = role.as_str();
    sqlx::query!("UPDATE users SET role = ? WHERE id = ?", role_s, id)
        .execute(&mut *tx)
        .await?;
    let target = format!("user:{id}");
    audit::record(
        &mut tx,
        now,
        Actor::User(by),
        "user.role",
        Some(&target),
        &serde_json::json!({"username": username, "old": old, "new": role_s}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Đặt lại mật khẩu: mật khẩu tạm mới, xóa TOTP (lần đăng nhập tới phải thiết
/// lập lại) và hủy mọi session của tài khoản. Trả (tên, mật khẩu tạm).
pub async fn reset(
    pool: &SqlitePool,
    hashing: &PasswordHashing,
    id: i64,
    by: i64,
    now: i64,
) -> Result<(String, String), UserError> {
    if id == by {
        return Err(UserError::OwnAccount);
    }
    let password = auth::temp_password()?;
    let hash = hashing.hash_async(password.clone()).await?;
    let mut tx = pool.begin().await?;
    let (username, _) = username_role(&mut tx, id).await?;
    sqlx::query!(
        "UPDATE users SET password_hash = ?, totp_secret = NULL WHERE id = ?",
        hash,
        id
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!("DELETE FROM sessions WHERE user_id = ?", id)
        .execute(&mut *tx)
        .await?;
    let target = format!("user:{id}");
    audit::record(
        &mut tx,
        now,
        Actor::User(by),
        "user.reset",
        Some(&target),
        &serde_json::json!({"username": username}),
    )
    .await?;
    tx.commit().await?;
    Ok((username, password))
}
