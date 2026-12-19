//! Ghi trạng thái máy vào SQLite: online/offline, `last_seen`, `machine_state`,
//! `inventory`, `packages` và `pending_updates`.

use fm_proto::{
    CmdAck, CmdResult, Command, Fingerprint, Heartbeat, Hello, Inventory, InventoryHash,
    PackageSource,
};
use sqlx::SqlitePool;
use tokio::sync::broadcast;

use crate::commands::{self, Deliver};
use crate::cpualert::Watch;
use crate::idle::{ActivityLog, Sample, UserState};
use crate::presence::StateStore;
use crate::unix_now;

#[derive(Debug, Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
    /// `machine_id` của máy vừa đổi online/offline hoặc inventory; trang web
    /// nghe kênh này để cập nhật qua SSE. Heartbeat không phát sự kiện.
    events: broadcast::Sender<i64>,
    /// Heartbeat gần đây của máy online, để xét máy rảnh (tự cập nhật).
    activity: ActivityLog,
    /// Theo dõi CPU cao kéo dài của máy online (cảnh báo CPU).
    cpu_watch: Watch,
}

impl SqliteStore {
    pub fn new(pool: SqlitePool) -> Self {
        let (events, _) = broadcast::channel(256);
        Self {
            pool,
            events,
            activity: ActivityLog::default(),
            cpu_watch: Watch::default(),
        }
    }

    /// Heartbeat gần đây của các máy online.
    pub fn activity(&self) -> &ActivityLog {
        &self.activity
    }

    /// Nghe sự kiện thay đổi của máy.
    pub fn subscribe(&self) -> broadcast::Receiver<i64> {
        self.events.subscribe()
    }

    /// Báo trang web rằng máy `machine_id` vừa đổi (trạng thái, inventory, lệnh).
    pub fn notify(&self, machine_id: i64) {
        // Không ai nghe (chưa mở trang nào) thì bỏ qua.
        let _ = self.events.send(machine_id);
    }

    /// Máy ứng với chứng chỉ client; `None` nếu chưa đăng ký hoặc đã thu hồi.
    pub async fn machine_by_fingerprint(&self, fp: &Fingerprint) -> sqlx::Result<Option<i64>> {
        let fp = fp.to_string();
        sqlx::query_scalar!(
            r#"SELECT id AS "id!" FROM machines WHERE cert_fingerprint = ?"#,
            fp
        )
        .fetch_optional(&self.pool)
        .await
    }

    /// Lúc server khởi động chưa có kết nối nào, nên mọi máy đều offline.
    pub async fn reset_all_offline(&self) -> sqlx::Result<()> {
        sqlx::query!("UPDATE machines SET online = 0 WHERE online <> 0")
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

impl StateStore for SqliteStore {
    async fn online(&self, machine_id: i64, hello: &Hello) -> anyhow::Result<()> {
        let now = unix_now();
        let hostname = hello.hostname.as_str();
        sqlx::query!(
            "UPDATE machines SET online = 1, last_seen = ?, agent_version = ?, hostname = ?
             WHERE id = ?",
            now,
            hello.agent_version,
            hostname,
            machine_id,
        )
        .execute(&self.pool)
        .await?;
        // Phiên mới: đếm thời gian rảnh lại từ đầu.
        self.activity.reset(machine_id);
        self.cpu_watch.reset(machine_id);
        self.notify(machine_id);
        Ok(())
    }

    async fn heartbeat(&self, machine_id: i64, hb: &Heartbeat) -> anyhow::Result<()> {
        let now = unix_now();
        let cpu = f64::from(hb.cpu_pct.get());
        let mem_used = i64::try_from(hb.mem_used)?;
        let mem_total = i64::try_from(hb.mem_total)?;
        let uptime = i64::try_from(hb.uptime_s)?;
        let disks = serde_json::to_string(&hb.disks)?;
        let ips = serde_json::to_string(&hb.ips)?;
        let users = serde_json::to_string(&hb.logged_users)?;
        let activity = hb
            .user_activity
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let top_procs = hb
            .top_procs
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;

        let mut tx = self.pool.begin().await?;
        sqlx::query!(
            "INSERT INTO machine_state
                 (machine_id, cpu_pct, mem_used, mem_total, disk_json, uptime,
                  ips_json, logged_users_json, user_activity_json, top_procs_json,
                  updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT (machine_id) DO UPDATE SET
                 cpu_pct = excluded.cpu_pct,
                 mem_used = excluded.mem_used,
                 mem_total = excluded.mem_total,
                 disk_json = excluded.disk_json,
                 uptime = excluded.uptime,
                 ips_json = excluded.ips_json,
                 logged_users_json = excluded.logged_users_json,
                 user_activity_json = excluded.user_activity_json,
                 top_procs_json = excluded.top_procs_json,
                 updated_at = excluded.updated_at",
            machine_id,
            cpu,
            mem_used,
            mem_total,
            disks,
            uptime,
            ips,
            users,
            activity,
            top_procs,
            now,
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!(
            "UPDATE machines SET last_seen = ?, online = 1 WHERE id = ?",
            now,
            machine_id
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        self.activity.record(
            machine_id,
            Sample {
                at: now,
                cpu_pct: hb.cpu_pct.get(),
                user: UserState::from_heartbeat(hb),
            },
        );
        // Không ai dùng máy: không đăng nhập, hoặc không thao tác/khóa màn hình
        // từ AWAY_MIN phút. Agent cũ có người đăng nhập thì coi là đang dùng.
        let away = match UserState::from_heartbeat(hb) {
            UserState::Nobody => true,
            UserState::Idle(s) => {
                i64::try_from(s).unwrap_or(i64::MAX) >= crate::cpualert::AWAY_MIN * 60
            }
            UserState::Busy => false,
        };
        let obs = self.cpu_watch.observe(
            machine_id,
            now,
            hb.cpu_pct.get(),
            hb.top_procs.as_ref(),
            away,
        );
        // Lỗi ở phần cảnh báo không làm hỏng heartbeat (đã ghi xong ở trên).
        match crate::cpualert::sync(&self.pool, machine_id, &obs).await {
            Ok(true) => self.notify(machine_id),
            Ok(false) => {}
            Err(err) => tracing::error!(machine_id, error = %err, "CPU alert check failed"),
        }
        Ok(())
    }

    async fn offline(&self, machine_id: i64) -> anyhow::Result<()> {
        sqlx::query!("UPDATE machines SET online = 0 WHERE id = ?", machine_id)
            .execute(&self.pool)
            .await?;
        self.activity.reset(machine_id);
        self.cpu_watch.reset(machine_id);
        self.notify(machine_id);
        Ok(())
    }

    async fn inventory_hash(&self, machine_id: i64) -> anyhow::Result<Option<InventoryHash>> {
        let stored = sqlx::query_scalar!(
            "SELECT hash FROM inventory WHERE machine_id = ?",
            machine_id
        )
        .fetch_optional(&self.pool)
        .await?;
        // Hash hỏng trong DB (không thể xảy ra qua code này) thì coi như chưa có.
        Ok(stored.and_then(|h| h.parse().ok()))
    }

    async fn inventory(&self, machine_id: i64, inv: &Inventory) -> anyhow::Result<()> {
        let now = unix_now();
        let hash = inv.hash.to_string();
        let hw = serde_json::to_string(&inv.hardware)?;
        let os = serde_json::to_string(&inv.os)?;
        let net = serde_json::to_string(&inv.network)?;
        let updates = i64::try_from(inv.updates.len())?;
        let security = i64::try_from(inv.updates.iter().filter(|u| u.security).count())?;
        let reboot = inv.reboot_required;
        let auto_upgrades = inv.auto_upgrades;

        let mut tx = self.pool.begin().await?;
        sqlx::query!(
            "INSERT INTO inventory
                 (machine_id, hash, hw_json, os_json, net_json, updates_count,
                  security_updates, reboot_required, auto_upgrades, collected_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT (machine_id) DO UPDATE SET
                 hash = excluded.hash,
                 hw_json = excluded.hw_json,
                 os_json = excluded.os_json,
                 net_json = excluded.net_json,
                 updates_count = excluded.updates_count,
                 security_updates = excluded.security_updates,
                 reboot_required = excluded.reboot_required,
                 auto_upgrades = excluded.auto_upgrades,
                 collected_at = excluded.collected_at",
            machine_id,
            hash,
            hw,
            os,
            net,
            updates,
            security,
            reboot,
            auto_upgrades,
            now,
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!("DELETE FROM packages WHERE machine_id = ?", machine_id)
            .execute(&mut *tx)
            .await?;
        for pkg in &inv.packages {
            let source = match pkg.source {
                PackageSource::Deb => "deb",
                PackageSource::Snap => "snap",
            };
            sqlx::query!(
                "INSERT INTO packages (machine_id, name, version, source) VALUES (?, ?, ?, ?)",
                machine_id,
                pkg.name,
                pkg.version,
                source,
            )
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query!(
            "DELETE FROM pending_updates WHERE machine_id = ?",
            machine_id
        )
        .execute(&mut *tx)
        .await?;
        for u in &inv.updates {
            sqlx::query!(
                "INSERT INTO pending_updates (machine_id, name, version, security)
                 VALUES (?, ?, ?, ?)",
                machine_id,
                u.name,
                u.version,
                u.security,
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        self.notify(machine_id);
        Ok(())
    }

    async fn deliverable(&self, machine_id: i64, which: Deliver) -> anyhow::Result<Vec<Command>> {
        commands::deliverable(&self.pool, machine_id, unix_now(), which).await
    }

    async fn command_sent(&self, machine_id: i64, cmd: &Command) -> anyhow::Result<()> {
        commands::mark_sent(&self.pool, machine_id, cmd.cmd_id).await?;
        self.notify(machine_id);
        Ok(())
    }

    async fn command_ack(&self, machine_id: i64, ack: &CmdAck) -> anyhow::Result<()> {
        if !commands::ack(&self.pool, machine_id, ack).await? {
            // Ack lặp lại, hoặc cmd_id không thuộc máy này: bỏ qua.
            tracing::debug!(machine_id, cmd_id = %ack.cmd_id, "cmd_ack for no waiting command");
        } else {
            self.notify(machine_id);
        }
        Ok(())
    }

    async fn command_result(&self, machine_id: i64, result: &CmdResult) -> anyhow::Result<()> {
        if commands::finish(&self.pool, machine_id, result, unix_now()).await? {
            tracing::info!(
                machine_id,
                cmd_id = %result.cmd_id,
                status = ?result.status,
                exit_code = result.exit_code,
                "command finished"
            );
            self.notify(machine_id);
        } else {
            tracing::warn!(
                machine_id,
                cmd_id = %result.cmd_id,
                "cmd_result for an unknown or already finished command; ignored"
            );
        }
        Ok(())
    }
}
