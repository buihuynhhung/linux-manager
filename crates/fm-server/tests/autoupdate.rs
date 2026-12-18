#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Tự cập nhật khi máy rảnh, trên SQLite thật (trong RAM) và nhật ký hoạt
//! động giả lập bằng các heartbeat ghi tay.

use fm_server::audit::Actor;
use fm_server::autoupdate::{self, AUTO_TTL_S, COOLDOWN_S, NewPolicy};
use fm_server::db;
use fm_server::idle::{ActivityLog, Sample, UserState};
use fm_server::presence::Registry;
use sqlx::SqlitePool;

const NOW: i64 = 1_797_206_400 + 3 * 3600; // 10:00 giờ VN.

struct Fleet {
    pool: SqlitePool,
    admin: i64,
    /// ws1 (Kế toán, rảnh), ws2 (Kế toán, đang dùng), ws3 (Kho, rảnh),
    /// ws4 (Kế toán, rảnh, không có bản vá), ws5 (Kế toán, rảnh, offline).
    ids: [i64; 5],
    log: ActivityLog,
}

async fn setup() -> Fleet {
    let pool = db::open_in_memory().await.unwrap();
    let admin = sqlx::query_scalar!(
        r#"INSERT INTO users (username, password_hash, role, created_at)
           VALUES ('admin', 'x', 'admin', 0) RETURNING id AS "id!""#
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let log = ActivityLog::default();
    let mut ids = [0; 5];
    for (i, (name, tag, online, security, user)) in [
        ("ws1", "Kế toán", true, 3, UserState::Idle(3600)),
        ("ws2", "Kế toán", true, 3, UserState::Busy),
        ("ws3", "Kho", true, 2, UserState::Nobody),
        ("ws4", "Kế toán", true, 0, UserState::Nobody),
        ("ws5", "Kế toán", false, 1, UserState::Nobody),
    ]
    .into_iter()
    .enumerate()
    {
        let tags = format!(r#"["{tag}"]"#);
        let fp = format!("fp{i}");
        let online = i64::from(online);
        let id = sqlx::query_scalar!(
            r#"INSERT INTO machines (hostname, cert_fingerprint, tags, enrolled_at, online)
               VALUES (?, ?, ?, 0, ?) RETURNING id AS "id!""#,
            name,
            fp,
            tags,
            online,
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query!(
            "INSERT INTO inventory (machine_id, hash, hw_json, os_json, net_json, updates_count,
                                    security_updates, reboot_required, collected_at)
             VALUES (?, 'h', '{}', '{}', '[]', ?, ?, 0, 0)",
            id,
            security,
            security,
        )
        .execute(&pool)
        .await
        .unwrap();
        // 20 phút heartbeat CPU thấp.
        for at in (NOW - 20 * 60..=NOW).step_by(30) {
            log.record(
                id,
                Sample {
                    at,
                    cpu_pct: 4.0,
                    user,
                },
            );
        }
        ids[i] = id;
    }
    Fleet {
        pool,
        admin,
        ids,
        log,
    }
}

fn policy(tag: Option<&str>) -> NewPolicy {
    NewPolicy {
        name: "Vá khi rảnh".into(),
        tag: tag.map(str::to_owned),
        machine_id: None,
        idle_min: 15,
        cpu_max: 30,
        window: None,
        tz_offset_min: 7 * 60,
    }
}

async fn commands(pool: &SqlitePool) -> Vec<(i64, String, Option<String>, i64, Option<i64>)> {
    sqlx::query!(
        "SELECT machine_id, action, params_json, expires_at, created_by FROM commands
         ORDER BY machine_id"
    )
    .fetch_all(pool)
    .await
    .unwrap()
    .into_iter()
    .map(|r| {
        (
            r.machine_id,
            r.action,
            r.params_json,
            r.expires_at,
            r.created_by,
        )
    })
    .collect()
}

async fn audit(pool: &SqlitePool) -> Vec<String> {
    sqlx::query_scalar!("SELECT action FROM audit_log ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn only_idle_machines_in_scope_with_security_updates_are_updated() {
    let f = setup().await;
    autoupdate::create(&f.pool, &policy(Some("Kế toán")), f.admin, NOW - 3600)
        .await
        .unwrap();
    let started = autoupdate::run_due(&f.pool, &Registry::default(), &f.log, NOW).await;
    assert_eq!(started, [f.ids[0]]);
    let cmds = commands(&f.pool).await;
    assert_eq!(cmds.len(), 1);
    let (machine, action, params, expires, by) = &cmds[0];
    assert_eq!(*machine, f.ids[0]);
    assert_eq!(action, "update");
    let params: serde_json::Value = serde_json::from_str(params.as_deref().unwrap()).unwrap();
    assert_eq!(params["mode"], "security");
    assert_eq!(params["low_priority"], true);
    assert_eq!(*expires, NOW + AUTO_TTL_S);
    assert_eq!(*by, Some(f.admin));
    assert_eq!(
        audit(&f.pool).await,
        ["autoupdate.create", "command.create", "autoupdate.run"]
    );

    // Lần xét sau: lệnh đang chờ nên không tạo thêm.
    let again = autoupdate::run_due(&f.pool, &Registry::default(), &f.log, NOW + 60).await;
    assert!(again.is_empty());
    assert_eq!(commands(&f.pool).await.len(), 1);
}

#[tokio::test]
async fn cooldown_after_any_update() {
    let f = setup().await;
    autoupdate::create(&f.pool, &policy(None), f.admin, 0)
        .await
        .unwrap();
    let started = autoupdate::run_due(&f.pool, &Registry::default(), &f.log, NOW).await;
    let mut started = started;
    started.sort_unstable();
    assert_eq!(started, [f.ids[0], f.ids[2]]);
    // Lệnh xong (lỗi) nhưng vẫn còn bản vá: chờ hết 6 giờ.
    sqlx::query!("UPDATE commands SET status = 'failed'")
        .execute(&f.pool)
        .await
        .unwrap();
    let later = NOW + COOLDOWN_S - 60;
    for id in f.ids {
        f.log.record(
            id,
            Sample {
                at: later,
                cpu_pct: 1.0,
                user: UserState::Nobody,
            },
        );
    }
    // Thiếu mẫu ở đầu cửa sổ thì cũng không chạy; ở đây cooldown chặn trước.
    assert!(
        autoupdate::candidates(&f.pool, None, None, later)
            .await
            .unwrap()
            .iter()
            .all(|id| *id != f.ids[0] && *id != f.ids[2])
    );
    let after = NOW + COOLDOWN_S + 1;
    let c = autoupdate::candidates(&f.pool, None, None, after)
        .await
        .unwrap();
    assert!(c.contains(&f.ids[0]) && c.contains(&f.ids[2]));
}

#[tokio::test]
async fn window_single_machine_disabled_and_orphaned_policies() {
    let f = setup().await;
    let registry = Registry::default();
    // Ngoài khung giờ 18:00–07:00 (giờ VN, giờ hiện tại 10:00).
    let mut p = policy(None);
    p.window = Some((18 * 60, 7 * 60));
    autoupdate::create(&f.pool, &p, f.admin, 0).await.unwrap();
    assert!(
        autoupdate::run_due(&f.pool, &registry, &f.log, NOW)
            .await
            .is_empty()
    );

    // Chính sách cho đúng ws3, bị tắt.
    let mut p = policy(None);
    p.machine_id = Some(f.ids[2]);
    let id = autoupdate::create(&f.pool, &p, f.admin, 0).await.unwrap();
    autoupdate::set_enabled(&f.pool, id, false, Actor::User(f.admin), 1)
        .await
        .unwrap();
    assert!(
        autoupdate::run_due(&f.pool, &registry, &f.log, NOW)
            .await
            .is_empty()
    );

    // Bật lại nhưng người tạo bị hạ xuống viewer: không chạy.
    autoupdate::set_enabled(&f.pool, id, true, Actor::User(f.admin), 2)
        .await
        .unwrap();
    sqlx::query!("UPDATE users SET role = 'viewer'")
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(
        autoupdate::run_due(&f.pool, &registry, &f.log, NOW)
            .await
            .is_empty()
    );
    sqlx::query!("UPDATE users SET role = 'admin'")
        .execute(&f.pool)
        .await
        .unwrap();
    assert_eq!(
        autoupdate::run_due(&f.pool, &registry, &f.log, NOW).await,
        [f.ids[2]]
    );

    assert!(
        autoupdate::delete(&f.pool, id, Actor::User(f.admin), 3)
            .await
            .unwrap()
    );
    assert!(
        !autoupdate::delete(&f.pool, id, Actor::User(f.admin), 3)
            .await
            .unwrap()
    );
    let actions = audit(&f.pool).await;
    for a in ["autoupdate.toggle", "autoupdate.run", "autoupdate.delete"] {
        assert!(actions.iter().any(|x| x == a), "{a}");
    }
}

#[tokio::test]
async fn reconnect_restarts_the_idle_clock() {
    let f = setup().await;
    autoupdate::create(&f.pool, &policy(Some("Kho")), f.admin, 0)
        .await
        .unwrap();
    f.log.reset(f.ids[2]);
    f.log.record(
        f.ids[2],
        Sample {
            at: NOW,
            cpu_pct: 1.0,
            user: UserState::Nobody,
        },
    );
    assert!(
        autoupdate::run_due(&f.pool, &Registry::default(), &f.log, NOW)
            .await
            .is_empty()
    );
}
