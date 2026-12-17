//! Lịch bảo trì: vào giờ đã đặt trong các ngày đã chọn, server tạo cùng một
//! lệnh (một trong 4 action cố định) cho mọi máy hoặc các máy có một tag.
//! Lệnh tạo ra đi qua đúng hàng đợi lệnh như khi admin bấm tay.

use std::time::Duration;

use fm_proto::Action;
use sqlx::SqlitePool;

use crate::audit::{self, Actor};
use crate::commands;
use crate::presence::Registry;

/// Số ký tự tối đa của tên lịch.
pub const MAX_NAME_CHARS: usize = 60;
/// Server tắt hay bận quá giờ chạy thì vẫn chạy bù nếu còn trong khoảng này;
/// trễ hơn thì bỏ lần đó (tránh restart máy giữa giờ làm việc).
pub const CATCH_UP_SECS: i64 = 10 * 60;
/// Chu kỳ kiểm tra lịch.
const SWEEP: Duration = Duration::from_secs(30);
const DAY: i64 = 86_400;

/// Tên thứ trong tuần, bit 0 = thứ Hai.
pub const WEEKDAY_LABELS: [&str; 7] = ["T2", "T3", "T4", "T5", "T6", "T7", "CN"];

/// Thứ của ngày thứ `day` kể từ 1970-01-01 (thứ Năm): 0 = thứ Hai … 6 = Chủ nhật.
fn weekday(day: i64) -> u32 {
    // 1970-01-01 là thứ Năm (3).
    (day + 3).rem_euclid(7) as u32
}

/// Lần chạy dự kiến gần nhất không sau `now` và cách `now` dưới
/// [`CATCH_UP_SECS`], nếu có (Unix giây).
pub fn due_occurrence(weekdays: i64, time_min: i64, tz_offset_min: i64, now: i64) -> Option<i64> {
    let offset = tz_offset_min * 60;
    let local_now = now + offset;
    let today = local_now.div_euclid(DAY);
    // Giờ chạy gần nửa đêm: lần chạy có thể thuộc hôm qua.
    [today, today - 1].into_iter().find_map(|day| {
        let at = day * DAY + time_min * 60;
        let on_day = weekdays & (1 << weekday(day)) != 0;
        (on_day && at <= local_now && local_now - at < CATCH_UP_SECS).then_some(at - offset)
    })
}

/// Lần chạy dự kiến kế tiếp sau `now` (Unix giây), `None` nếu không chọn ngày nào.
pub fn next_occurrence(weekdays: i64, time_min: i64, tz_offset_min: i64, now: i64) -> Option<i64> {
    let offset = tz_offset_min * 60;
    let today = (now + offset).div_euclid(DAY);
    (today..=today + 7).find_map(|day| {
        let at = day * DAY + time_min * 60 - offset;
        (weekdays & (1 << weekday(day)) != 0 && at > now).then_some(at)
    })
}

/// "T2, T4, T6" hoặc "Hằng ngày".
pub fn describe_weekdays(weekdays: i64) -> String {
    if weekdays & 0x7f == 0x7f {
        return "Hằng ngày".into();
    }
    WEEKDAY_LABELS
        .iter()
        .enumerate()
        .filter(|(i, _)| weekdays & (1 << i) != 0)
        .map(|(_, l)| *l)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Lịch mới, đã kiểm tra.
#[derive(Debug, Clone)]
pub struct NewSchedule {
    pub name: String,
    pub action: Action,
    /// Chỉ máy có tag này. Không dùng cùng `machine_id`.
    pub tag: Option<String>,
    /// Chỉ một máy. `tag` và `machine_id` đều `None` là mọi máy.
    pub machine_id: Option<i64>,
    pub weekdays: i64,
    pub time_min: i64,
    pub tz_offset_min: i64,
}

/// Tạo lịch và ghi `schedule.create` trong cùng một transaction.
pub async fn create(
    pool: &SqlitePool,
    s: &NewSchedule,
    user_id: i64,
    now: i64,
) -> anyhow::Result<i64> {
    anyhow::ensure!(
        s.tag.is_none() || s.machine_id.is_none(),
        "a schedule targets a tag or a machine, not both"
    );
    let (action, params) = commands::split_action(&s.action)?;
    let mut tx = pool.begin().await?;
    let id = sqlx::query_scalar!(
        r#"INSERT INTO schedules
             (name, action, params_json, tag, machine_id, weekdays, time_min,
              tz_offset_min, created_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           RETURNING id AS "id!""#,
        s.name,
        action,
        params,
        s.tag,
        s.machine_id,
        s.weekdays,
        s.time_min,
        s.tz_offset_min,
        user_id,
        now,
    )
    .fetch_one(&mut *tx)
    .await?;
    let params_value: serde_json::Value = match &params {
        Some(p) => serde_json::from_str(p)?,
        None => serde_json::Value::Null,
    };
    audit::record(
        &mut tx,
        now,
        Actor::User(user_id),
        "schedule.create",
        Some(&format!("schedule:{id}")),
        &serde_json::json!({
            "name": s.name,
            "action": action,
            "params": params_value,
            "tag": s.tag,
            "machine_id": s.machine_id,
            "weekdays": s.weekdays,
            "time_min": s.time_min,
            "tz_offset_min": s.tz_offset_min,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(id)
}

/// Bật/tắt lịch. `false` nếu không có lịch này.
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
        "UPDATE schedules SET enabled = ? WHERE id = ? RETURNING name",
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
        "schedule.toggle",
        Some(&format!("schedule:{id}")),
        &serde_json::json!({ "name": name, "enabled": enabled }),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Xóa lịch (lệnh đã tạo trước đó giữ nguyên). `false` nếu không có lịch này.
pub async fn delete(pool: &SqlitePool, id: i64, actor: Actor, now: i64) -> sqlx::Result<bool> {
    let mut tx = pool.begin().await?;
    let name = sqlx::query_scalar!("DELETE FROM schedules WHERE id = ? RETURNING name", id)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(name) = name else {
        return Ok(false);
    };
    audit::record(
        &mut tx,
        now,
        actor,
        "schedule.delete",
        Some(&format!("schedule:{id}")),
        &serde_json::json!({ "name": name }),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Chạy các lịch đến giờ. Trả về các máy vừa có lệnh mới (để báo trang web).
pub async fn run_due(pool: &SqlitePool, registry: &Registry, now: i64) -> Vec<i64> {
    let rows = match sqlx::query!(
        r#"SELECT s.id AS "id!", s.name, s.action, s.params_json, s.tag, s.machine_id, s.weekdays,
                  s.time_min, s.tz_offset_min, s.created_by, s.created_at, s.last_run_at,
                  u.role AS "role?"
           FROM schedules s
           LEFT JOIN users u ON u.id = s.created_by
           WHERE s.enabled = 1
           ORDER BY s.id"#
    )
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(err) => {
            tracing::error!(error = %err, "cannot read schedules");
            return Vec::new();
        }
    };
    let mut touched = Vec::new();
    for r in rows {
        let Some(at) = due_occurrence(r.weekdays, r.time_min, r.tz_offset_min, now) else {
            continue;
        };
        // Lịch tạo sau giờ chạy của hôm nay thì đợi lần sau.
        if at <= r.created_at.max(r.last_run_at.unwrap_or(i64::MIN)) {
            continue;
        }
        let run = Run {
            id: r.id,
            name: &r.name,
            action: &r.action,
            params: r.params_json.as_deref(),
            tag: r.tag.as_deref(),
            machine_id: r.machine_id,
            created_by: r.created_by,
            creator_admin: r.role.as_deref() == Some("admin"),
            at,
        };
        match run_one(pool, registry, &run, now).await {
            Ok(machines) => touched.extend(machines),
            Err(err) => tracing::error!(schedule = r.id, error = %err, "schedule run failed"),
        }
    }
    touched
}

struct Run<'a> {
    id: i64,
    name: &'a str,
    action: &'a str,
    params: Option<&'a str>,
    tag: Option<&'a str>,
    machine_id: Option<i64>,
    created_by: i64,
    creator_admin: bool,
    /// Giờ chạy dự kiến của lần này.
    at: i64,
}

async fn run_one(
    pool: &SqlitePool,
    registry: &Registry,
    run: &Run<'_>,
    now: i64,
) -> anyhow::Result<Vec<i64>> {
    // Giữ chỗ lần chạy trước khi tạo lệnh: không bao giờ chạy một lần hai lượt.
    let claimed = sqlx::query!(
        "UPDATE schedules SET last_run_at = ?
         WHERE id = ? AND enabled = 1 AND (last_run_at IS NULL OR last_run_at < ?)",
        run.at,
        run.id,
        run.at,
    )
    .execute(pool)
    .await?
    .rows_affected();
    if claimed != 1 {
        return Ok(Vec::new());
    }
    let target = format!("schedule:{}", run.id);
    // Người tạo không còn là admin thì lịch không được ra lệnh nhân danh họ.
    if !run.creator_admin {
        let mut conn = pool.acquire().await?;
        audit::record(
            &mut conn,
            now,
            Actor::System,
            "schedule.skip",
            Some(&target),
            &serde_json::json!({ "name": run.name, "reason": "creator is not an admin" }),
        )
        .await?;
        tracing::warn!(
            schedule = run.id,
            "schedule skipped: creator is not an admin"
        );
        return Ok(Vec::new());
    }
    // Đi qua deserialize nên tham số được kiểm tra lại.
    let action: Action = commands::join_action(run.action, run.params)?;
    let machines = sqlx::query_scalar!(
        r#"SELECT m.id AS "id!" FROM machines m
           WHERE m.cert_fingerprint IS NOT NULL
             AND (? IS NULL OR EXISTS (SELECT 1 FROM json_each(m.tags) t WHERE t.value = ?))
             AND (? IS NULL OR m.id = ?)
           ORDER BY m.id"#,
        run.tag,
        run.tag,
        run.machine_id,
        run.machine_id,
    )
    .fetch_all(pool)
    .await?;
    let cmd_ids = if machines.is_empty() {
        Vec::new()
    } else {
        commands::create_many(
            pool,
            registry,
            &machines,
            &action,
            Actor::User(run.created_by),
            now,
        )
        .await?
    };
    let mut conn = pool.acquire().await?;
    audit::record(
        &mut conn,
        now,
        Actor::System,
        "schedule.run",
        Some(&target),
        &serde_json::json!({
            "name": run.name,
            "scheduled_at": run.at,
            "machines": machines,
            "cmd_ids": cmd_ids.iter().map(ToString::to_string).collect::<Vec<_>>(),
        }),
    )
    .await?;
    tracing::info!(schedule = run.id, machines = machines.len(), "schedule ran");
    Ok(machines)
}

/// Vòng kiểm tra lịch, chạy suốt đời server.
pub async fn run_scheduler(pool: SqlitePool, registry: Registry, store: crate::state::SqliteStore) {
    let mut ticker = tokio::time::interval(SWEEP);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let mut machines = run_due(&pool, &registry, crate::unix_now()).await;
        machines.sort_unstable();
        machines.dedup();
        for id in machines {
            store.notify(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-14 00:00 UTC, thứ Hai.
    const MON: i64 = 1_797_206_400;
    const VN: i64 = 7 * 60;

    #[test]
    fn weekday_of_known_dates() {
        assert_eq!(weekday(0), 3); // 1970-01-01, thứ Năm
        assert_eq!(weekday(MON / DAY), 0);
        assert_eq!(weekday(MON / DAY + 6), 6);
        assert_eq!(weekday(-1), 2);
    }

    #[test]
    fn due_only_inside_the_catch_up_window() {
        // 22:00 giờ VN thứ Hai = 15:00 UTC thứ Hai.
        let at = MON + 15 * 3600;
        let mon = 1;
        assert_eq!(due_occurrence(mon, 22 * 60, VN, at - 1), None);
        assert_eq!(due_occurrence(mon, 22 * 60, VN, at), Some(at));
        assert_eq!(due_occurrence(mon, 22 * 60, VN, at + 599), Some(at));
        assert_eq!(due_occurrence(mon, 22 * 60, VN, at + 600), None);
        // Thứ Ba không chọn.
        assert_eq!(due_occurrence(1 << 1, 22 * 60, VN, at), None);
    }

    #[test]
    fn due_across_local_midnight() {
        // 23:55 giờ VN Chủ nhật; kiểm tra lúc 00:02 thứ Hai (giờ VN).
        let sun = 1 << 6;
        let at = MON - VN * 60 - 5 * 60;
        assert_eq!(due_occurrence(sun, 23 * 60 + 55, VN, at + 7 * 60), Some(at));
        // UTC âm: 01:00 thứ Hai ở UTC-5 là 06:00 UTC thứ Hai.
        assert_eq!(
            due_occurrence(1, 60, -300, MON + 6 * 3600),
            Some(MON + 6 * 3600)
        );
    }

    #[test]
    fn next_run() {
        // Thứ Hai 12:00 VN, lịch T2/T4 lúc 22:00 → tối nay.
        let noon = MON - VN * 60 + 12 * 3600;
        let mask = 1 | (1 << 2);
        assert_eq!(
            next_occurrence(mask, 22 * 60, VN, noon),
            Some(MON - VN * 60 + 22 * 3600)
        );
        // Sau giờ chạy thì sang thứ Tư.
        assert_eq!(
            next_occurrence(mask, 10 * 60, VN, noon),
            Some(MON - VN * 60 + 2 * DAY + 10 * 3600)
        );
        // Chỉ thứ Hai, đã qua giờ: thứ Hai tuần sau.
        assert_eq!(
            next_occurrence(1, 10 * 60, VN, noon),
            Some(MON - VN * 60 + 7 * DAY + 10 * 3600)
        );
        assert_eq!(next_occurrence(0, 0, 0, noon), None);
    }

    #[test]
    fn weekday_text() {
        assert_eq!(describe_weekdays(0x7f), "Hằng ngày");
        assert_eq!(describe_weekdays(1 | 4 | 16), "T2, T4, T6");
        assert_eq!(describe_weekdays(1 << 6), "CN");
    }
}
