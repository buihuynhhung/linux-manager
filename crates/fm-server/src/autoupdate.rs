//! Tự cập nhật bản vá bảo mật khi máy rảnh: admin tạo chính sách cho mọi máy,
//! một tag hoặc một máy. Mỗi phút server xét các máy online trong phạm vi có
//! bản vá bảo mật; máy nào đã rảnh đủ lâu (xem [`crate::idle`]) và trong khung
//! giờ cho phép thì được tạo lệnh `update` (security, ưu tiên thấp) nhân danh
//! người tạo chính sách, đi qua đúng hàng đợi lệnh như khi bấm tay.

use std::collections::HashSet;
use std::time::Duration;

use fm_proto::{Action, UpdateMode, UpdateParams};
use sqlx::SqlitePool;

use crate::audit::{self, Actor};
use crate::commands;
use crate::idle::{ActivityLog, Thresholds};
use crate::presence::Registry;

/// Số ký tự tối đa của tên chính sách.
pub const MAX_NAME_CHARS: usize = 60;
/// Phạm vi số phút rảnh của một chính sách.
pub const IDLE_MIN_RANGE: std::ops::RangeInclusive<i64> = 5..=crate::idle::MAX_IDLE_MIN;
/// Phạm vi ngưỡng CPU (%).
pub const CPU_MAX_RANGE: std::ops::RangeInclusive<i64> = 5..=90;
/// Hạn chót của lệnh tự cập nhật: ngắn, vì máy rảnh lúc này chưa chắc còn
/// rảnh sau đó.
pub const AUTO_TTL_S: i64 = 15 * 60;
/// Máy có lệnh `update` (bất kỳ ai tạo) trong khoảng này thì không tự cập nhật
/// nữa, để lệnh lỗi không bị lặp lại liên tục.
pub const COOLDOWN_S: i64 = 6 * 60 * 60;
/// Chu kỳ xét chính sách.
const SWEEP: Duration = Duration::from_secs(60);
const DAY_MIN: i64 = 24 * 60;

/// Lệnh mà chính sách tạo ra.
pub fn action() -> Action {
    Action::Update(UpdateParams {
        mode: UpdateMode::Security,
        low_priority: true,
    })
}

/// `now` (Unix giây) có nằm trong khung giờ [start, end) theo múi giờ
/// `tz_offset_min` không. `start > end` là khung qua nửa đêm; không có khung
/// là mọi lúc.
pub fn in_window(window: Option<(i64, i64)>, tz_offset_min: i64, now: i64) -> bool {
    let Some((start, end)) = window else {
        return true;
    };
    let local_min = (now / 60 + tz_offset_min).rem_euclid(DAY_MIN);
    if start <= end {
        (start..end).contains(&local_min)
    } else {
        local_min >= start || local_min < end
    }
}

/// Chính sách mới, đã kiểm tra.
#[derive(Debug, Clone)]
pub struct NewPolicy {
    pub name: String,
    /// Chỉ máy có tag này. Không dùng cùng `machine_id`.
    pub tag: Option<String>,
    /// Chỉ một máy. `tag` và `machine_id` đều `None` là mọi máy.
    pub machine_id: Option<i64>,
    pub idle_min: i64,
    pub cpu_max: i64,
    /// Khung giờ (phút từ 00:00, giờ địa phương), `None` là mọi lúc.
    pub window: Option<(i64, i64)>,
    pub tz_offset_min: i64,
}

/// Tạo chính sách và ghi `autoupdate.create` trong cùng một transaction.
pub async fn create(
    pool: &SqlitePool,
    p: &NewPolicy,
    user_id: i64,
    now: i64,
) -> anyhow::Result<i64> {
    anyhow::ensure!(
        p.tag.is_none() || p.machine_id.is_none(),
        "a policy targets a tag or a machine, not both"
    );
    anyhow::ensure!(
        IDLE_MIN_RANGE.contains(&p.idle_min),
        "idle_min out of range"
    );
    anyhow::ensure!(CPU_MAX_RANGE.contains(&p.cpu_max), "cpu_max out of range");
    let (start, end) = p.window.unzip();
    let mut tx = pool.begin().await?;
    let id = sqlx::query_scalar!(
        r#"INSERT INTO auto_update_policies
             (name, tag, machine_id, idle_min, cpu_max, window_start_min, window_end_min,
              tz_offset_min, created_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           RETURNING id AS "id!""#,
        p.name,
        p.tag,
        p.machine_id,
        p.idle_min,
        p.cpu_max,
        start,
        end,
        p.tz_offset_min,
        user_id,
        now,
    )
    .fetch_one(&mut *tx)
    .await?;
    audit::record(
        &mut tx,
        now,
        Actor::User(user_id),
        "autoupdate.create",
        Some(&format!("autoupdate:{id}")),
        &serde_json::json!({
            "name": p.name,
            "tag": p.tag,
            "machine_id": p.machine_id,
            "idle_min": p.idle_min,
            "cpu_max": p.cpu_max,
            "window_start_min": start,
            "window_end_min": end,
            "tz_offset_min": p.tz_offset_min,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(id)
}

/// Bật/tắt chính sách. `false` nếu không có chính sách này.
pub async fn set_enabled(
    pool: &SqlitePool,
    id: i64,
    enabled: bool,
    actor: Actor,
    now: i64,
) -> sqlx::Result<bool> {
    let mut tx = pool.begin().await?;
    let flag = i64::from(enabled);
    let name = sqlx::query_scalar!(
        "UPDATE auto_update_policies SET enabled = ? WHERE id = ? RETURNING name",
        flag,
        id
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(name) = name else {
        return Ok(false);
    };
    audit::record(
        &mut tx,
        now,
        actor,
        "autoupdate.toggle",
        Some(&format!("autoupdate:{id}")),
        &serde_json::json!({ "name": name, "enabled": enabled }),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Xóa chính sách (lệnh đã tạo giữ nguyên). `false` nếu không có.
pub async fn delete(pool: &SqlitePool, id: i64, actor: Actor, now: i64) -> sqlx::Result<bool> {
    let mut tx = pool.begin().await?;
    let name = sqlx::query_scalar!(
        "DELETE FROM auto_update_policies WHERE id = ? RETURNING name",
        id
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(name) = name else {
        return Ok(false);
    };
    audit::record(
        &mut tx,
        now,
        actor,
        "autoupdate.delete",
        Some(&format!("autoupdate:{id}")),
        &serde_json::json!({ "name": name }),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Các máy online, chưa thu hồi, trong phạm vi, có bản vá bảo mật và không có
/// lệnh `update` đang chờ/đang chạy hay mới tạo trong [`COOLDOWN_S`].
pub async fn candidates(
    pool: &SqlitePool,
    tag: Option<&str>,
    machine_id: Option<i64>,
    now: i64,
) -> sqlx::Result<Vec<i64>> {
    let since = now - COOLDOWN_S;
    sqlx::query_scalar!(
        r#"SELECT m.id AS "id!" FROM machines m
           JOIN inventory i ON i.machine_id = m.id
           WHERE m.cert_fingerprint IS NOT NULL
             AND m.online = 1
             AND i.security_updates > 0
             AND (? IS NULL OR EXISTS (SELECT 1 FROM json_each(m.tags) t WHERE t.value = ?))
             AND (? IS NULL OR m.id = ?)
             AND NOT EXISTS (
                 SELECT 1 FROM commands c
                 WHERE c.machine_id = m.id AND c.action = 'update'
                   AND (c.status IN ('pending', 'sent', 'running') OR c.created_at > ?))
           ORDER BY m.id"#,
        tag,
        tag,
        machine_id,
        machine_id,
        since,
    )
    .fetch_all(pool)
    .await
}

/// Xét mọi chính sách đang bật; tạo lệnh cho máy đủ điều kiện. Trả về các máy
/// vừa có lệnh mới (để báo trang web).
pub async fn run_due(
    pool: &SqlitePool,
    registry: &Registry,
    activity: &ActivityLog,
    now: i64,
) -> Vec<i64> {
    let policies = match sqlx::query!(
        r#"SELECT p.id AS "id!", p.name, p.tag, p.machine_id, p.idle_min, p.cpu_max,
                  p.window_start_min, p.window_end_min, p.tz_offset_min, p.created_by,
                  u.role AS "role?"
           FROM auto_update_policies p
           LEFT JOIN users u ON u.id = p.created_by
           WHERE p.enabled = 1
           ORDER BY p.id"#
    )
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(err) => {
            tracing::error!(error = %err, "cannot read auto-update policies");
            return Vec::new();
        }
    };
    let mut started = HashSet::new();
    for p in policies {
        // Người tạo không còn là admin thì chính sách không ra lệnh nhân danh họ
        // (trang chính sách báo điều này).
        if p.role.as_deref() != Some("admin") {
            continue;
        }
        let window = p.window_start_min.zip(p.window_end_min);
        if !in_window(window, p.tz_offset_min, now) {
            continue;
        }
        let machines = match candidates(pool, p.tag.as_deref(), p.machine_id, now).await {
            Ok(m) => m,
            Err(err) => {
                tracing::error!(policy = p.id, error = %err, "cannot list auto-update machines");
                continue;
            }
        };
        #[allow(clippy::cast_precision_loss)]
        let t = Thresholds {
            idle_min: p.idle_min,
            cpu_max: p.cpu_max as f32,
        };
        for machine_id in machines {
            if started.contains(&machine_id) || !activity.is_idle(machine_id, now, t) {
                continue;
            }
            match start(
                pool,
                registry,
                machine_id,
                p.id,
                &p.name,
                p.created_by,
                t,
                now,
            )
            .await
            {
                Ok(()) => {
                    started.insert(machine_id);
                }
                Err(err) => tracing::error!(
                    policy = p.id,
                    machine_id,
                    error = %err,
                    "cannot queue auto-update"
                ),
            }
        }
    }
    started.into_iter().collect()
}

/// Tạo lệnh tự cập nhật cho một máy cùng `command.create` và `autoupdate.run`
/// trong một transaction.
#[allow(clippy::too_many_arguments)]
async fn start(
    pool: &SqlitePool,
    registry: &Registry,
    machine_id: i64,
    policy_id: i64,
    policy_name: &str,
    created_by: i64,
    t: Thresholds,
    now: i64,
) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    let cmd_id = commands::insert_with_ttl(
        &mut tx,
        machine_id,
        &action(),
        Actor::User(created_by),
        now,
        AUTO_TTL_S,
    )
    .await?;
    audit::record(
        &mut tx,
        now,
        Actor::System,
        "autoupdate.run",
        Some(&format!("machine:{machine_id}")),
        &serde_json::json!({
            "policy_id": policy_id,
            "name": policy_name,
            "cmd_id": cmd_id.to_string(),
            "idle_min": t.idle_min,
            "cpu_max": t.cpu_max,
        }),
    )
    .await?;
    tx.commit().await?;
    registry.kick(machine_id);
    tracing::info!(machine_id, policy = policy_id, %cmd_id, "auto-update queued (machine idle)");
    Ok(())
}

/// Vòng xét chính sách, chạy suốt đời server.
pub async fn run_auto_update(
    pool: SqlitePool,
    registry: Registry,
    store: crate::state::SqliteStore,
) {
    let mut ticker = tokio::time::interval(SWEEP);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        for id in run_due(&pool, &registry, store.activity(), crate::unix_now()).await {
            store.notify(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-14 00:00 UTC.
    const DAY0: i64 = 1_797_206_400;
    const VN: i64 = 7 * 60;

    fn at_vn(h: i64, m: i64) -> i64 {
        DAY0 + (h * 60 + m - VN) * 60
    }

    #[test]
    fn window_check() {
        assert!(in_window(None, VN, at_vn(10, 0)));
        // 12:00–13:30 giờ VN.
        let lunch = Some((12 * 60, 13 * 60 + 30));
        assert!(!in_window(lunch, VN, at_vn(11, 59)));
        assert!(in_window(lunch, VN, at_vn(12, 0)));
        assert!(in_window(lunch, VN, at_vn(13, 29)));
        assert!(!in_window(lunch, VN, at_vn(13, 30)));
        // 18:00–07:00, qua nửa đêm.
        let night = Some((18 * 60, 7 * 60));
        assert!(in_window(night, VN, at_vn(18, 0)));
        assert!(in_window(night, VN, at_vn(23, 59)));
        assert!(in_window(night, VN, at_vn(0, 0)));
        assert!(in_window(night, VN, at_vn(6, 59)));
        assert!(!in_window(night, VN, at_vn(7, 0)));
        assert!(!in_window(night, VN, at_vn(12, 0)));
    }

    #[test]
    fn policy_command_is_a_low_priority_security_update() {
        let json = serde_json::to_value(action()).unwrap_or_default();
        assert_eq!(json["action"], "update");
        assert_eq!(json["params"]["mode"], "security");
        assert_eq!(json["params"]["low_priority"], true);
    }
}
