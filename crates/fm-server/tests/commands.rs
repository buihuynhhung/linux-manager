#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Hàng đợi lệnh trên SQLite thật (trong RAM).

use fm_proto::{
    Action, CmdAck, CmdResult, DelayMin, LogText, NotifyMessage, PowerParams, ResultStatus,
    UpdateMode, UpdateParams, Uuid,
};
use fm_server::audit::Actor;
use fm_server::commands::{self, Deliver};
use fm_server::db;
use fm_server::presence::Registry;
use sqlx::SqlitePool;

const NOW: i64 = 1_765_790_000;

async fn setup() -> (SqlitePool, i64, i64) {
    let pool = db::open_in_memory().await.unwrap();
    let mut ids = Vec::new();
    for name in ["ws1", "ws2"] {
        let id = sqlx::query_scalar!(
            r#"INSERT INTO machines (hostname, cert_fingerprint, enrolled_at)
               VALUES (?, ?, ?) RETURNING id AS "id!""#,
            name,
            name,
            NOW,
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        ids.push(id);
    }
    (pool, ids[0], ids[1])
}

fn reboot() -> Action {
    Action::Reboot(PowerParams {
        delay_min: DelayMin::new(5).unwrap(),
        message: NotifyMessage::new("Bảo trì".into()).unwrap(),
    })
}

fn update() -> Action {
    Action::Update(UpdateParams {
        mode: UpdateMode::Security,
        low_priority: false,
    })
}

async fn status(pool: &SqlitePool, id: Uuid) -> String {
    let id = id.to_string();
    sqlx::query_scalar!("SELECT status FROM commands WHERE id = ?", id)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn result(cmd_id: Uuid, status: ResultStatus) -> CmdResult {
    CmdResult {
        cmd_id,
        status,
        exit_code: Some(0),
        log: LogText::new("ok".into()).unwrap(),
    }
}

#[tokio::test]
async fn create_writes_the_command_and_the_audit_log() {
    let (pool, m1, _) = setup().await;
    let id = commands::create(
        &pool,
        &Registry::default(),
        m1,
        &reboot(),
        Actor::System,
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(id.get_version_num(), 4);

    let sid = id.to_string();
    let row = sqlx::query!(
        "SELECT machine_id, action, params_json, status, created_by, created_at, expires_at
         FROM commands WHERE id = ?",
        sid
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row.machine_id, m1);
    assert_eq!(row.action, "reboot");
    assert_eq!(
        row.params_json.as_deref(),
        Some(r#"{"delay_min":5,"message":"Bảo trì"}"#)
    );
    assert_eq!(row.status, "pending");
    assert_eq!(row.created_by, None);
    assert_eq!(row.created_at, NOW);
    assert_eq!(row.expires_at, NOW + 15 * 60, "reboot: 15 minutes");

    let audit = sqlx::query!("SELECT action, target, detail FROM audit_log")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(audit.action, "command.create");
    assert_eq!(
        audit.target.as_deref(),
        Some(format!("machine:{m1}").as_str())
    );
    let detail: serde_json::Value = serde_json::from_str(audit.detail.as_deref().unwrap()).unwrap();
    assert_eq!(detail["cmd_id"], sid);
    assert_eq!(detail["action"], "reboot");
    assert_eq!(detail["params"]["delay_min"], 5);

    let upd = commands::create(
        &pool,
        &Registry::default(),
        m1,
        &update(),
        Actor::System,
        NOW,
    )
    .await
    .unwrap();
    let cmds = commands::deliverable(&pool, m1, NOW, Deliver::All)
        .await
        .unwrap();
    assert_eq!(cmds.len(), 2);
    assert_eq!(cmds[1].cmd_id, upd);
    assert_eq!(cmds[1].expires_at, NOW + 24 * 3600, "update: 24 hours");
    assert_eq!(cmds[0].action, reboot());
}

#[tokio::test]
async fn expired_commands_are_never_delivered() {
    let (pool, m1, _) = setup().await;
    let reg = Registry::default();
    let id = commands::create(&pool, &reg, m1, &reboot(), Actor::System, NOW)
        .await
        .unwrap();
    let late = NOW + 15 * 60;

    // Ngay trước hạn: vẫn gửi được.
    let cmds = commands::deliverable(&pool, m1, late - 1, Deliver::All)
        .await
        .unwrap();
    assert_eq!(cmds.len(), 1);
    commands::mark_sent(&pool, m1, id).await.unwrap();

    // Tới hạn mà chưa có ack (máy rớt mạng): bỏ, không gửi lại.
    let cmds = commands::deliverable(&pool, m1, late, Deliver::All)
        .await
        .unwrap();
    assert!(cmds.is_empty());
    assert_eq!(status(&pool, id).await, "expired");

    // Kết quả tới muộn cho lệnh đã hết hạn thì bị bỏ qua.
    assert!(
        !commands::finish(&pool, m1, &result(id, ResultStatus::Done), late)
            .await
            .unwrap()
    );
    assert_eq!(status(&pool, id).await, "expired");
}

#[tokio::test]
async fn sweeper_expires_pending_commands_of_offline_machines() {
    let (pool, m1, m2) = setup().await;
    let reg = Registry::default();
    let reboot_id = commands::create(&pool, &reg, m1, &reboot(), Actor::System, NOW)
        .await
        .unwrap();
    let update_id = commands::create(&pool, &reg, m2, &update(), Actor::System, NOW)
        .await
        .unwrap();

    assert!(
        commands::expire_due(&pool, NOW + 60)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        commands::expire_due(&pool, NOW + 15 * 60).await.unwrap(),
        vec![m1]
    );
    assert_eq!(status(&pool, reboot_id).await, "expired");
    assert_eq!(status(&pool, update_id).await, "pending");

    let finished_at = {
        let id = reboot_id.to_string();
        sqlx::query_scalar!("SELECT finished_at FROM commands WHERE id = ?", id)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert_eq!(finished_at, Some(NOW + 15 * 60));
}

#[tokio::test]
async fn running_commands_stay_out_of_the_sweeper_and_are_resent() {
    let (pool, m1, _) = setup().await;
    let reg = Registry::default();
    let id = commands::create(&pool, &reg, m1, &update(), Actor::System, NOW)
        .await
        .unwrap();
    commands::mark_sent(&pool, m1, id).await.unwrap();
    assert!(
        commands::ack(&pool, m1, &CmdAck { cmd_id: id })
            .await
            .unwrap()
    );
    assert_eq!(status(&pool, id).await, "running");

    // Đang chạy thì hạn chót không còn áp dụng: chờ kết quả.
    let late = NOW + 48 * 3600;
    assert!(commands::expire_due(&pool, late).await.unwrap().is_empty());
    // Khi máy nối lại, lệnh đang chạy được gửi lại để agent trả kết quả đã có.
    let all = commands::deliverable(&pool, m1, late, Deliver::All)
        .await
        .unwrap();
    assert_eq!(all.len(), 1);
    // Nhưng lệnh mới tạo trong lúc online thì chỉ gửi lệnh pending.
    let new = commands::deliverable(&pool, m1, late, Deliver::New)
        .await
        .unwrap();
    assert!(new.is_empty());

    assert!(
        commands::finish(&pool, m1, &result(id, ResultStatus::Done), late)
            .await
            .unwrap()
    );
    assert_eq!(status(&pool, id).await, "done");
    // Kết quả lặp lại không ghi đè.
    assert!(
        !commands::finish(&pool, m1, &result(id, ResultStatus::Failed), late)
            .await
            .unwrap()
    );
    assert_eq!(status(&pool, id).await, "done");
}

#[tokio::test]
async fn a_machine_cannot_touch_another_machines_commands() {
    let (pool, m1, m2) = setup().await;
    let id = commands::create(
        &pool,
        &Registry::default(),
        m1,
        &reboot(),
        Actor::System,
        NOW,
    )
    .await
    .unwrap();
    assert!(
        !commands::ack(&pool, m2, &CmdAck { cmd_id: id })
            .await
            .unwrap()
    );
    assert!(
        !commands::finish(&pool, m2, &result(id, ResultStatus::Done), NOW)
            .await
            .unwrap()
    );
    assert_eq!(status(&pool, id).await, "pending");
    assert!(
        commands::deliverable(&pool, m2, NOW, Deliver::All)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn only_pending_commands_can_be_cancelled_and_are_never_sent() {
    use fm_server::commands::CancelOutcome;
    let (pool, m1, _) = setup().await;
    let reg = Registry::default();
    let id = commands::create(&pool, &reg, m1, &reboot(), Actor::System, NOW)
        .await
        .unwrap();
    let (outcome, machine) = commands::cancel(&pool, id, Actor::System, NOW + 5)
        .await
        .unwrap();
    assert_eq!((outcome, machine), (CancelOutcome::Cancelled, Some(m1)));
    assert_eq!(status(&pool, id).await, "cancelled");
    let audit =
        sqlx::query_scalar!("SELECT COUNT(*) FROM audit_log WHERE action = 'command.cancel'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audit, 1);
    // Không bao giờ được gửi, không bị lượt quét hết hạn đổi trạng thái.
    let all = commands::deliverable(&pool, m1, NOW + 10, Deliver::All)
        .await
        .unwrap();
    assert!(all.is_empty());
    assert!(
        commands::expire_due(&pool, NOW + 3600)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(status(&pool, id).await, "cancelled");
    // Hủy lần nữa: không còn pending.
    let (outcome, _) = commands::cancel(&pool, id, Actor::System, NOW + 20)
        .await
        .unwrap();
    assert_eq!(outcome, CancelOutcome::NotPending);

    // Đã gửi thì không hủy được.
    let sent = commands::create(&pool, &reg, m1, &update(), Actor::System, NOW)
        .await
        .unwrap();
    commands::mark_sent(&pool, m1, sent).await.unwrap();
    let (outcome, _) = commands::cancel(&pool, sent, Actor::System, NOW)
        .await
        .unwrap();
    assert_eq!(outcome, CancelOutcome::NotPending);
    assert_eq!(status(&pool, sent).await, "sent");

    let (outcome, machine) = commands::cancel(&pool, Uuid::from_u128(42), Actor::System, NOW)
        .await
        .unwrap();
    assert_eq!((outcome, machine), (CancelOutcome::NotFound, None));
}

#[tokio::test]
async fn a_cancel_that_loses_the_race_with_delivery_follows_the_agent() {
    // Admin hủy đúng lúc lệnh vừa ghi xuống kết nối (chưa kịp `sent`): agent
    // vẫn chạy, nên ack và kết quả của agent thắng.
    let (pool, m1, _) = setup().await;
    let reg = Registry::default();
    let id = commands::create(&pool, &reg, m1, &update(), Actor::System, NOW)
        .await
        .unwrap();
    commands::cancel(&pool, id, Actor::System, NOW + 1)
        .await
        .unwrap();
    commands::mark_sent(&pool, m1, id).await.unwrap();
    assert_eq!(status(&pool, id).await, "cancelled");
    assert!(
        commands::ack(&pool, m1, &CmdAck { cmd_id: id })
            .await
            .unwrap()
    );
    assert_eq!(status(&pool, id).await, "running");
    assert!(
        commands::finish(&pool, m1, &result(id, ResultStatus::Done), NOW + 60)
            .await
            .unwrap()
    );
    assert_eq!(status(&pool, id).await, "done");
}

#[tokio::test]
async fn cancelled_migration_keeps_existing_commands() {
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use std::str::FromStr;
    let opts = SqliteConnectOptions::from_str("sqlite::memory:")
        .unwrap()
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .unwrap();
    let full = sqlx::migrate!("./migrations");
    let mut before = sqlx::migrate!("./migrations");
    before.migrations = full
        .migrations
        .iter()
        .filter(|m| m.version < 20261217000001)
        .cloned()
        .collect::<Vec<_>>()
        .into();
    before.run(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO machines (hostname, cert_fingerprint, enrolled_at) VALUES ('a', 'x', 1);
         INSERT INTO commands (id, machine_id, action, status, created_at, expires_at, log)
         VALUES ('c1', 1, 'update', 'done', 5, 6, 'ok');",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO inventory (machine_id, hash, hw_json, os_json, net_json, updates_count,
                                security_updates, reboot_required, collected_at)
         VALUES (1, 'aa', '{}', '{}', '[]', 2, 1, 0, 5)",
    )
    .execute(&pool)
    .await
    .unwrap();
    full.run(&pool).await.unwrap();
    // Hash bị làm hỏng để agent gửi lại inventory (kèm danh sách bản cập nhật).
    let hash: (String,) = sqlx::query_as("SELECT hash FROM inventory")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(hash.0.parse::<fm_proto::InventoryHash>().is_err());
    let row: (String, String, Option<String>) =
        sqlx::query_as("SELECT id, status, log FROM commands")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(row, ("c1".into(), "done".into(), Some("ok".into())));
    sqlx::query("UPDATE commands SET status = 'cancelled'")
        .execute(&pool)
        .await
        .unwrap();
}
