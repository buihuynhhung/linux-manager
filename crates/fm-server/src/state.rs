//! Ghi trạng thái máy vào SQLite: online/offline, `last_seen`, `machine_state`.

use fm_proto::{Fingerprint, Heartbeat, Hello};
use sqlx::SqlitePool;

use crate::presence::StateStore;
use crate::unix_now;

#[derive(Debug, Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
}

impl SqliteStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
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

        let mut tx = self.pool.begin().await?;
        sqlx::query!(
            "INSERT INTO machine_state
                 (machine_id, cpu_pct, mem_used, mem_total, disk_json, uptime,
                  ips_json, logged_users_json, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT (machine_id) DO UPDATE SET
                 cpu_pct = excluded.cpu_pct,
                 mem_used = excluded.mem_used,
                 mem_total = excluded.mem_total,
                 disk_json = excluded.disk_json,
                 uptime = excluded.uptime,
                 ips_json = excluded.ips_json,
                 logged_users_json = excluded.logged_users_json,
                 updated_at = excluded.updated_at",
            machine_id,
            cpu,
            mem_used,
            mem_total,
            disks,
            uptime,
            ips,
            users,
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
        Ok(())
    }

    async fn offline(&self, machine_id: i64) -> anyhow::Result<()> {
        sqlx::query!("UPDATE machines SET online = 0 WHERE id = ?", machine_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}
