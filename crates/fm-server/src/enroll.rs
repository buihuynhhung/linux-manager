//! Token đăng ký và xử lý `POST /enroll`.
//!
//! Token dùng một lần, hết hạn sau 24 giờ. DB chỉ lưu SHA-256 của phần bí mật.

use fm_proto::{EnrollRequest, EnrollResponse, EnrollToken, TokenSecret, hex};
use serde_json::json;
use sqlx::SqlitePool;
use time::OffsetDateTime;

use crate::audit::{self, Actor};
use crate::pki::{self, Ca, CsrError};

/// Thời gian sống của token đăng ký.
pub const TOKEN_TTL_SECS: i64 = 24 * 3600;

#[derive(Debug, thiserror::Error)]
pub enum EnrollError {
    #[error("unknown enroll token")]
    UnknownToken,
    #[error("enroll token was already used")]
    TokenUsed,
    #[error("enroll token has expired")]
    TokenExpired,
    #[error(transparent)]
    Csr(#[from] CsrError),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

fn token_hash(secret: &TokenSecret) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, secret.as_bytes());
    hex::encode(digest.as_ref())
}

/// Tạo token mới, lưu hash và ghi audit. Trả về token đầy đủ để đưa cho admin.
pub async fn create_token(
    pool: &SqlitePool,
    ca: &Ca,
    actor: Actor,
    now: i64,
) -> anyhow::Result<(EnrollToken, i64)> {
    create_token_for(pool, ca.fingerprint(), actor, now).await
}

/// Như [`create_token`], khi chỉ có fingerprint của CA (trang web không giữ
/// khóa riêng của CA agent).
pub async fn create_token_for(
    pool: &SqlitePool,
    ca_fingerprint: fm_proto::Fingerprint,
    actor: Actor,
    now: i64,
) -> anyhow::Result<(EnrollToken, i64)> {
    let secret = TokenSecret::from_bytes(pki::random_bytes()?);
    let hash = token_hash(&secret);
    let expires_at = now + TOKEN_TTL_SECS;

    let mut tx = pool.begin().await?;
    sqlx::query!(
        "INSERT INTO enroll_tokens (token_hash, expires_at) VALUES (?, ?)",
        hash,
        expires_at,
    )
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut tx,
        now,
        actor,
        "enroll_token.create",
        None,
        &json!({ "expires_at": expires_at }),
    )
    .await?;
    tx.commit().await?;

    let token = EnrollToken {
        secret,
        ca_fingerprint,
    };
    Ok((token, expires_at))
}

/// Kiểm tra token, tạo máy mới và ký chứng chỉ client, tất cả trong một
/// transaction: lỗi ở bất kỳ bước nào thì token vẫn còn nguyên.
pub async fn enroll(
    pool: &SqlitePool,
    ca: &Ca,
    req: &EnrollRequest,
    now: i64,
) -> Result<EnrollResponse, EnrollError> {
    let hash = token_hash(&req.token);
    let now_dt = OffsetDateTime::from_unix_timestamp(now).map_err(anyhow::Error::from)?;

    let mut tx = pool.begin().await?;

    let token = sqlx::query!(
        "SELECT expires_at, used_by FROM enroll_tokens WHERE token_hash = ?",
        hash
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(EnrollError::UnknownToken)?;
    if token.used_by.is_some() {
        return Err(EnrollError::TokenUsed);
    }
    if token.expires_at <= now {
        return Err(EnrollError::TokenExpired);
    }

    let hostname = req.hostname.as_str();
    let machine_id = sqlx::query_scalar!(
        "INSERT INTO machines (hostname, enrolled_at) VALUES (?, ?) RETURNING id",
        hostname,
        now,
    )
    .fetch_one(&mut *tx)
    .await?;

    let cert = ca.sign_client_csr(&req.csr_pem, machine_id, now_dt)?;
    let cert_fp = pki::fingerprint(cert.der()).to_string();
    sqlx::query!(
        "UPDATE machines SET cert_fingerprint = ? WHERE id = ?",
        cert_fp,
        machine_id,
    )
    .execute(&mut *tx)
    .await?;

    // Điều kiện `used_by IS NULL` chặn hai yêu cầu cùng dùng một token.
    let claimed = sqlx::query!(
        "UPDATE enroll_tokens SET used_by = ? WHERE token_hash = ? AND used_by IS NULL",
        machine_id,
        hash,
    )
    .execute(&mut *tx)
    .await?;
    if claimed.rows_affected() != 1 {
        return Err(EnrollError::TokenUsed);
    }

    let target = format!("machine:{machine_id}");
    audit::record(
        &mut tx,
        now,
        Actor::System,
        "machine.enroll",
        Some(&target),
        &json!({ "hostname": hostname, "cert_fingerprint": cert_fp }),
    )
    .await?;
    tx.commit().await?;

    tracing::info!(machine_id, hostname, "machine enrolled");
    Ok(EnrollResponse {
        machine_id,
        cert_pem: cert.pem(),
        ca_pem: ca.cert_pem().to_owned(),
    })
}
