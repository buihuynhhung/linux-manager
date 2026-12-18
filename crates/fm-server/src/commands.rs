//! Hàng đợi lệnh: lệnh admin tạo ra được ghi vào bảng `commands` trước rồi mới
//! gửi xuống máy. Máy offline thì lệnh chờ ở `pending` và được gửi khi máy kết
//! nối lại; quá hạn chót thì chuyển sang `expired` và không bao giờ được gửi.
//!
//! Trạng thái: `pending` → `sent` (đã ghi xuống WebSocket) → `running` (agent
//! gửi `cmd_ack`) → `done` / `failed` / `expired` (agent gửi `cmd_result`, hoặc
//! server tự đánh dấu quá hạn). Admin hủy được lệnh còn `pending`
//! (→ `cancelled`).

use std::time::Duration;

use fm_proto::{Action, CmdAck, CmdResult, Command, ResultStatus, Uuid};
use sqlx::SqlitePool;

use crate::audit::{self, Actor};
use crate::presence::Registry;

/// Hạn mặc định của `reboot` và `shutdown`: 15 phút.
pub const POWER_TTL_S: i64 = 15 * 60;
/// Hạn mặc định của `update`: 24 giờ.
pub const UPDATE_TTL_S: i64 = 24 * 60 * 60;
/// Hạn mặc định của `refresh`: 15 phút (sau đó inventory đằng nào cũng được
/// gửi lại khi máy kết nối, nên chờ lâu hơn không có ích).
pub const REFRESH_TTL_S: i64 = 15 * 60;
/// Chu kỳ quét lệnh quá hạn.
pub const EXPIRY_SWEEP: Duration = Duration::from_secs(30);

/// Hạn chót mặc định của mỗi action, tính bằng giây.
pub fn default_ttl(action: &Action) -> i64 {
    match action {
        Action::Refresh => REFRESH_TTL_S,
        Action::Update(_) => UPDATE_TTL_S,
        Action::Reboot(_) | Action::Shutdown(_) => POWER_TTL_S,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandStatus {
    Pending,
    Sent,
    Running,
    Done,
    Failed,
    Expired,
    Cancelled,
}

impl CommandStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Sent => "sent",
            Self::Running => "running",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Self::Pending,
            "sent" => Self::Sent,
            "running" => Self::Running,
            "done" => Self::Done,
            "failed" => Self::Failed,
            "expired" => Self::Expired,
            "cancelled" => Self::Cancelled,
            _ => return None,
        })
    }
}

impl From<ResultStatus> for CommandStatus {
    fn from(s: ResultStatus) -> Self {
        match s {
            ResultStatus::Done => Self::Done,
            ResultStatus::Failed => Self::Failed,
            ResultStatus::Expired => Self::Expired,
        }
    }
}

/// Tách `Action` thành cột `action` và `params_json`.
pub(crate) fn split_action(action: &Action) -> anyhow::Result<(String, Option<String>)> {
    let mut value = serde_json::to_value(action)?;
    let name = value
        .get("action")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("action without a name"))?
        .to_owned();
    let params = value
        .as_object_mut()
        .and_then(|o| o.remove("params"))
        .map(|p| p.to_string());
    Ok((name, params))
}

/// Dựng lại `Action` từ DB; đi qua deserialize nên tham số được kiểm tra lại.
pub(crate) fn join_action(name: &str, params: Option<&str>) -> anyhow::Result<Action> {
    let mut obj = serde_json::Map::new();
    obj.insert("action".into(), name.into());
    if let Some(p) = params {
        obj.insert("params".into(), serde_json::from_str(p)?);
    }
    Ok(serde_json::from_value(serde_json::Value::Object(obj))?)
}

/// UUID phiên bản 4 từ bộ sinh số ngẫu nhiên của ring.
fn random_uuid() -> anyhow::Result<Uuid> {
    let mut b = crate::pki::random_bytes::<16>()?;
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // variant RFC 4122
    Ok(Uuid::from_bytes(b))
}

/// Tạo lệnh cho một máy: ghi `commands` và `audit_log` trong cùng một
/// transaction, rồi báo phiên của máy (nếu đang online) gửi xuống ngay.
pub async fn create(
    pool: &SqlitePool,
    registry: &Registry,
    machine_id: i64,
    action: &Action,
    actor: Actor,
    now: i64,
) -> anyhow::Result<Uuid> {
    let mut tx = pool.begin().await?;
    let cmd_id = insert(&mut tx, machine_id, action, actor, now).await?;
    tx.commit().await?;
    registry.kick(machine_id);
    Ok(cmd_id)
}

/// Tạo cùng một lệnh cho nhiều máy (thao tác hàng loạt) trong một
/// transaction: mỗi máy một dòng `commands` và một `command.create`, cộng một
/// `command.bulk` tóm tắt. Lỗi ở bất kỳ máy nào thì không máy nào có lệnh.
/// Trả `cmd_id` theo thứ tự `machine_ids`.
pub async fn create_many(
    pool: &SqlitePool,
    registry: &Registry,
    machine_ids: &[i64],
    action: &Action,
    actor: Actor,
    now: i64,
) -> anyhow::Result<Vec<Uuid>> {
    let mut tx = pool.begin().await?;
    let mut ids = Vec::with_capacity(machine_ids.len());
    for &machine_id in machine_ids {
        ids.push(insert(&mut tx, machine_id, action, actor, now).await?);
    }
    let (name, params) = split_action(action)?;
    let params_value: serde_json::Value = match &params {
        Some(p) => serde_json::from_str(p)?,
        None => serde_json::Value::Null,
    };
    audit::record(
        &mut tx,
        now,
        actor,
        "command.bulk",
        None,
        &serde_json::json!({
            "action": name,
            "params": params_value,
            "machines": machine_ids,
            "cmd_ids": ids.iter().map(ToString::to_string).collect::<Vec<_>>(),
        }),
    )
    .await?;
    tx.commit().await?;
    tracing::info!(count = ids.len(), action = name, "bulk command queued");
    for &machine_id in machine_ids {
        registry.kick(machine_id);
    }
    Ok(ids)
}

/// Ghi một lệnh và `command.create` của nó vào transaction đang mở.
async fn insert(
    tx: &mut sqlx::SqliteConnection,
    machine_id: i64,
    action: &Action,
    actor: Actor,
    now: i64,
) -> anyhow::Result<Uuid> {
    insert_with_ttl(tx, machine_id, action, actor, now, default_ttl(action)).await
}

/// Như [`insert`] nhưng với hạn chót riêng (`ttl_s` giây kể từ `now`).
pub(crate) async fn insert_with_ttl(
    tx: &mut sqlx::SqliteConnection,
    machine_id: i64,
    action: &Action,
    actor: Actor,
    now: i64,
    ttl_s: i64,
) -> anyhow::Result<Uuid> {
    let cmd_id = random_uuid()?;
    let id = cmd_id.to_string();
    let (name, params) = split_action(action)?;
    let expires_at = now + ttl_s;
    let created_by = match actor {
        Actor::User(id) => Some(id),
        Actor::System => None,
    };

    sqlx::query!(
        "INSERT INTO commands
             (id, machine_id, action, params_json, status, created_by, created_at, expires_at)
         VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)",
        id,
        machine_id,
        name,
        params,
        created_by,
        now,
        expires_at,
    )
    .execute(&mut *tx)
    .await?;
    let target = format!("machine:{machine_id}");
    let params_value: serde_json::Value = match &params {
        Some(p) => serde_json::from_str(p)?,
        None => serde_json::Value::Null,
    };
    audit::record(
        tx,
        now,
        actor,
        "command.create",
        Some(&target),
        &serde_json::json!({
            "cmd_id": id,
            "action": name,
            "params": params_value,
            "expires_at": expires_at,
        }),
    )
    .await?;
    tracing::info!(machine_id, %cmd_id, action = name, expires_at, "command queued");
    Ok(cmd_id)
}

/// Chuyển mọi lệnh chưa tới máy (`pending`, `sent`) đã quá hạn sang `expired`.
/// Trả `machine_id` của các lệnh bị đánh dấu (mỗi lệnh một phần tử).
pub async fn expire_due(pool: &SqlitePool, now: i64) -> sqlx::Result<Vec<i64>> {
    sqlx::query_scalar!(
        "UPDATE commands SET status = 'expired', finished_at = ?
         WHERE status IN ('pending', 'sent') AND expires_at <= ?
         RETURNING machine_id",
        now,
        now,
    )
    .fetch_all(pool)
    .await
}

/// Quét lệnh quá hạn mãi mãi (chạy trong task riêng của server). Máy có lệnh
/// vừa hết hạn được báo qua SSE để "Lệnh gần đây" và lịch sử cập nhật ngay.
pub async fn run_expiry(pool: SqlitePool, store: crate::state::SqliteStore) {
    let mut ticker = tokio::time::interval(EXPIRY_SWEEP);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        match expire_due(&pool, crate::unix_now()).await {
            Ok(mut machines) if !machines.is_empty() => {
                tracing::info!(count = machines.len(), "commands expired");
                machines.sort_unstable();
                machines.dedup();
                for machine_id in machines {
                    store.notify(machine_id);
                }
            }
            Ok(_) => {}
            Err(err) => tracing::error!(error = %err, "cannot expire commands"),
        }
    }
}

/// Những lệnh cần gửi xuống máy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deliver {
    /// Chỉ lệnh mới (`pending`): khi admin vừa tạo lệnh trong lúc máy online.
    New,
    /// Mọi lệnh chưa xong (`pending`, `sent`, `running`): khi máy vừa kết nối.
    /// Lệnh đã gửi mà chưa có kết quả có thể đã mất cùng kết nối cũ; gửi lại
    /// là an toàn vì agent bỏ qua `cmd_id` đã chạy (`done.log`) và trả lại kết
    /// quả đã có. `running` được gửi lại kể cả khi đã quá hạn, để lấy kết quả
    /// của lệnh đã chạy.
    All,
}

/// Lệnh cần gửi xuống máy, cũ trước. Lệnh chưa tới máy mà đã quá hạn thì được
/// đánh dấu `expired` ở đây, không bao giờ được gửi.
pub async fn deliverable(
    pool: &SqlitePool,
    machine_id: i64,
    now: i64,
    which: Deliver,
) -> anyhow::Result<Vec<Command>> {
    sqlx::query!(
        "UPDATE commands SET status = 'expired', finished_at = ?
         WHERE machine_id = ? AND status IN ('pending', 'sent') AND expires_at <= ?",
        now,
        machine_id,
        now,
    )
    .execute(pool)
    .await?;

    let all = which == Deliver::All;
    let rows = sqlx::query!(
        r#"SELECT id AS "id!", action, params_json, expires_at FROM commands
           WHERE machine_id = ?
             AND (status = 'pending' OR (? AND status IN ('sent', 'running')))
           ORDER BY created_at, rowid"#,
        machine_id,
        all,
    )
    .fetch_all(pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let parsed = row
            .id
            .parse::<Uuid>()
            .map_err(anyhow::Error::from)
            .and_then(|id| Ok((id, join_action(&row.action, row.params_json.as_deref())?)));
        match parsed {
            Ok((cmd_id, action)) => out.push(Command {
                cmd_id,
                expires_at: row.expires_at,
                action,
            }),
            // Không thể xảy ra qua code này; bỏ qua thay vì chặn cả hàng đợi.
            Err(err) => {
                tracing::error!(machine_id, cmd_id = row.id, error = %err, "corrupt command row")
            }
        }
    }
    Ok(out)
}

/// Kết quả hủy lệnh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    Cancelled,
    /// Lệnh không còn `pending` (đã gửi, đang chạy hoặc đã xong).
    NotPending,
    NotFound,
}

/// `pending` → `cancelled` (chỉ lệnh chưa được gửi xuống máy), ghi
/// `command.cancel` vào audit trong cùng transaction. Trả máy của lệnh.
pub async fn cancel(
    pool: &SqlitePool,
    cmd_id: Uuid,
    actor: Actor,
    now: i64,
) -> anyhow::Result<(CancelOutcome, Option<i64>)> {
    let id = cmd_id.to_string();
    let mut tx = pool.begin().await?;
    let Some(machine_id) = sqlx::query_scalar!("SELECT machine_id FROM commands WHERE id = ?", id)
        .fetch_optional(&mut *tx)
        .await?
    else {
        return Ok((CancelOutcome::NotFound, None));
    };
    let done = sqlx::query!(
        "UPDATE commands SET status = 'cancelled', finished_at = ?
         WHERE id = ? AND status = 'pending'",
        now,
        id,
    )
    .execute(&mut *tx)
    .await?;
    if done.rows_affected() == 0 {
        return Ok((CancelOutcome::NotPending, Some(machine_id)));
    }
    let target = format!("machine:{machine_id}");
    audit::record(
        &mut tx,
        now,
        actor,
        "command.cancel",
        Some(&target),
        &serde_json::json!({ "cmd_id": id }),
    )
    .await?;
    tx.commit().await?;
    tracing::info!(machine_id, %cmd_id, "command cancelled");
    Ok((CancelOutcome::Cancelled, Some(machine_id)))
}

/// `pending` → `sent` sau khi lệnh đã được ghi xuống WebSocket.
pub async fn mark_sent(pool: &SqlitePool, machine_id: i64, cmd_id: Uuid) -> sqlx::Result<()> {
    let id = cmd_id.to_string();
    sqlx::query!(
        "UPDATE commands SET status = 'sent'
         WHERE id = ? AND machine_id = ? AND status = 'pending'",
        id,
        machine_id,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// `pending`/`sent` → `running` khi agent báo đã nhận. Trả `false` nếu không
/// có lệnh đó cho máy này ở trạng thái chờ (ví dụ ack lặp lại).
///
/// `cancelled` cũng được nhận: admin hủy đúng lúc lệnh vừa được ghi xuống
/// kết nối (trước khi kịp thành `sent`), agent vẫn chạy nó, nên trạng thái
/// phải theo sự thật thay vì giữ "đã hủy".
pub async fn ack(pool: &SqlitePool, machine_id: i64, ack: &CmdAck) -> sqlx::Result<bool> {
    let id = ack.cmd_id.to_string();
    let done = sqlx::query!(
        "UPDATE commands SET status = 'running', finished_at = NULL
         WHERE id = ? AND machine_id = ? AND status IN ('pending', 'sent', 'cancelled')",
        id,
        machine_id,
    )
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// Ghi kết quả của lệnh chưa xong. Lệnh của máy khác hoặc đã có kết quả thì
/// bỏ qua và trả `false`.
pub async fn finish(
    pool: &SqlitePool,
    machine_id: i64,
    result: &CmdResult,
    now: i64,
) -> sqlx::Result<bool> {
    let id = result.cmd_id.to_string();
    let status = CommandStatus::from(result.status).as_str();
    let log = result.log.as_str();
    let done = sqlx::query!(
        "UPDATE commands SET status = ?, finished_at = ?, exit_code = ?, log = ?
         WHERE id = ? AND machine_id = ? AND status IN ('pending', 'sent', 'running', 'cancelled')",
        status,
        now,
        result.exit_code,
        log,
        id,
        machine_id,
    )
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use fm_proto::{DelayMin, NotifyMessage, PowerParams, UpdateMode, UpdateParams};

    #[test]
    fn action_columns_round_trip() {
        let actions = [
            Action::Refresh,
            Action::Update(UpdateParams {
                mode: UpdateMode::Security,
                low_priority: false,
            }),
            Action::Reboot(PowerParams {
                delay_min: DelayMin::new(5).unwrap(),
                message: NotifyMessage::new("Bảo trì".into()).unwrap(),
            }),
        ];
        for a in actions {
            let (name, params) = split_action(&a).unwrap();
            assert_eq!(join_action(&name, params.as_deref()).unwrap(), a);
        }
        assert_eq!(
            split_action(&Action::Refresh).unwrap(),
            ("refresh".into(), None)
        );
    }

    #[test]
    fn stored_params_are_validated_again() {
        let bad = r#"{"delay_min":31,"message":""}"#;
        assert!(join_action("reboot", Some(bad)).is_err());
        assert!(join_action("shell", None).is_err());
    }

    #[test]
    fn default_deadlines() {
        assert_eq!(default_ttl(&Action::Refresh), 15 * 60);
        let update = Action::Update(UpdateParams {
            mode: UpdateMode::All,
            low_priority: false,
        });
        assert_eq!(default_ttl(&update), 24 * 3600);
    }
}
