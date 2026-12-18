#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Bộ chạy lịch bảo trì trên SQLite thật (trong RAM).

use fm_proto::{Action, UpdateMode, UpdateParams};
use fm_server::db;
use fm_server::presence::Registry;
use fm_server::schedules::{self, NewSchedule};
use sqlx::SqlitePool;

// 2026-12-14 00:00 UTC, thứ Hai.
const MON: i64 = 1_797_206_400;
// 22:00 thứ Hai giờ VN.
const AT: i64 = MON + 15 * 3600;

async fn setup() -> (SqlitePool, i64, [i64; 3]) {
    let pool = db::open_in_memory().await.unwrap();
    let user = sqlx::query_scalar!(
        r#"INSERT INTO users (username, password_hash, role, created_at)
           VALUES ('admin', 'x', 'admin', 0) RETURNING id AS "id!""#
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut ids = [0; 3];
    for (i, (name, tags, fp)) in [
        ("ws1", r#"["Kế toán"]"#, Some("fp1")),
        ("ws2", r#"["Kho"]"#, Some("fp2")),
        // Đã thu hồi.
        ("ws3", r#"["Kế toán"]"#, None),
    ]
    .into_iter()
    .enumerate()
    {
        ids[i] = sqlx::query_scalar!(
            r#"INSERT INTO machines (hostname, cert_fingerprint, tags, enrolled_at)
               VALUES (?, ?, ?, 0) RETURNING id AS "id!""#,
            name,
            fp,
            tags,
        )
        .fetch_one(&pool)
        .await
        .unwrap();
    }
    (pool, user, ids)
}

fn schedule(tag: Option<&str>) -> NewSchedule {
    NewSchedule {
        name: "Vá tối thứ Hai".into(),
        action: Action::Update(UpdateParams {
            mode: UpdateMode::Security,
            low_priority: false,
        }),
        tag: tag.map(str::to_owned),
        machine_id: None,
        weekdays: 1,
        time_min: 22 * 60,
        tz_offset_min: 7 * 60,
    }
}

async fn commands(pool: &SqlitePool) -> Vec<(i64, String, Option<i64>)> {
    sqlx::query!("SELECT machine_id, action, created_by FROM commands ORDER BY machine_id")
        .fetch_all(pool)
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.machine_id, r.action, r.created_by))
        .collect()
}

async fn audit(pool: &SqlitePool) -> Vec<String> {
    sqlx::query_scalar!("SELECT action FROM audit_log ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn runs_once_at_the_scheduled_time_on_matching_machines() {
    let (pool, user, [ws1, _, _]) = setup().await;
    let registry = Registry::default();
    schedules::create(&pool, &schedule(Some("Kế toán")), user, MON)
        .await
        .unwrap();

    assert!(
        schedules::run_due(&pool, &registry, AT - 1)
            .await
            .is_empty()
    );
    assert!(commands(&pool).await.is_empty());

    // Máy đã thu hồi không nhận lệnh; lệnh mang tên người tạo lịch.
    assert_eq!(schedules::run_due(&pool, &registry, AT + 30).await, [ws1]);
    assert_eq!(
        commands(&pool).await,
        [(ws1, "update".to_owned(), Some(user))]
    );
    assert_eq!(
        audit(&pool).await,
        [
            "schedule.create",
            "command.create",
            "command.bulk",
            "schedule.run"
        ]
    );
    let last = sqlx::query_scalar!("SELECT last_run_at FROM schedules")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(last, Some(AT));

    // Không chạy lặp trong cùng cửa sổ.
    assert!(
        schedules::run_due(&pool, &registry, AT + 60)
            .await
            .is_empty()
    );
    assert_eq!(commands(&pool).await.len(), 1);

    // Tuần sau chạy tiếp.
    let next = AT + 7 * 86_400;
    assert_eq!(schedules::run_due(&pool, &registry, next).await, [ws1]);
    assert_eq!(commands(&pool).await.len(), 2);
}

#[tokio::test]
async fn all_machines_when_no_tag() {
    let (pool, user, [ws1, ws2, _]) = setup().await;
    let registry = Registry::default();
    schedules::create(&pool, &schedule(None), user, MON)
        .await
        .unwrap();
    assert_eq!(schedules::run_due(&pool, &registry, AT).await, [ws1, ws2]);
}

#[tokio::test]
async fn one_machine_only() {
    let (pool, user, [_, ws2, ws3]) = setup().await;
    let registry = Registry::default();
    let mut s = schedule(None);
    s.machine_id = Some(ws2);
    schedules::create(&pool, &s, user, MON).await.unwrap();
    // Máy đã thu hồi: lần chạy không tạo lệnh nào.
    s.machine_id = Some(ws3);
    schedules::create(&pool, &s, user, MON).await.unwrap();
    assert_eq!(schedules::run_due(&pool, &registry, AT).await, [ws2]);
    assert_eq!(
        commands(&pool).await,
        [(ws2, "update".to_owned(), Some(user))]
    );
    // Không nhận cả tag lẫn máy.
    s.tag = Some("Kho".into());
    assert!(schedules::create(&pool, &s, user, MON).await.is_err());
}

#[tokio::test]
async fn skips_late_new_disabled_and_demoted() {
    let (pool, user, _) = setup().await;
    let registry = Registry::default();

    // Quá cửa sổ chạy bù: bỏ lần này.
    let id = schedules::create(&pool, &schedule(None), user, MON)
        .await
        .unwrap();
    assert!(
        schedules::run_due(&pool, &registry, AT + 600)
            .await
            .is_empty()
    );

    // Lịch tạo sau giờ chạy hôm nay thì đợi tuần sau.
    schedules::delete(&pool, id, fm_server::audit::Actor::User(user), MON)
        .await
        .unwrap();
    schedules::create(&pool, &schedule(None), user, AT + 10)
        .await
        .unwrap();
    assert!(
        schedules::run_due(&pool, &registry, AT + 60)
            .await
            .is_empty()
    );

    // Đang tắt thì không chạy.
    let id = sqlx::query_scalar!(r#"SELECT id AS "id!" FROM schedules"#)
        .fetch_one(&pool)
        .await
        .unwrap();
    let next = AT + 7 * 86_400;
    schedules::set_enabled(&pool, id, false, fm_server::audit::Actor::User(user), AT)
        .await
        .unwrap();
    assert!(schedules::run_due(&pool, &registry, next).await.is_empty());

    // Người tạo bị hạ xuống viewer: bỏ qua, có audit.
    schedules::set_enabled(&pool, id, true, fm_server::audit::Actor::User(user), AT)
        .await
        .unwrap();
    sqlx::query!("UPDATE users SET role = 'viewer'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(schedules::run_due(&pool, &registry, next).await.is_empty());
    assert!(commands(&pool).await.is_empty());
    assert_eq!(
        audit(&pool).await.last().map(String::as_str),
        Some("schedule.skip")
    );
    // Lần đó đã được tính, không thử lại.
    assert!(
        schedules::run_due(&pool, &registry, next + 60)
            .await
            .is_empty()
    );
    assert_eq!(
        audit(&pool)
            .await
            .iter()
            .filter(|a| *a == "schedule.skip")
            .count(),
        1
    );
}
