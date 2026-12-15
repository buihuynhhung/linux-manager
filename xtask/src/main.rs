//! `cargo xtask dev-db`: tạo lại `target/dev.db` từ migration của fm-server.
//!
//! Macro `sqlx::query!` đọc `DATABASE_URL` trong `.env` (trỏ tới file này) để
//! kiểm tra SQL lúc biên dịch. Chạy lại lệnh này mỗi khi thêm migration.

use std::path::Path;

use anyhow::{Context, bail};
use sqlx::Connection;
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};

const DEV_DB: &str = "target/dev.db";

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("dev-db") => dev_db().await,
        _ => bail!("usage: cargo xtask dev-db"),
    }
}

async fn dev_db() -> anyhow::Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("xtask has no parent directory")?;
    let db = root.join(DEV_DB);
    std::fs::create_dir_all(db.parent().context("bad db path")?)?;
    for suffix in ["", "-wal", "-shm"] {
        let path = root.join(format!("{DEV_DB}{suffix}"));
        if path.exists() {
            std::fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
        }
    }

    let opts = SqliteConnectOptions::new()
        .filename(&db)
        .create_if_missing(true);
    let mut conn = SqliteConnection::connect_with(&opts).await?;
    sqlx::migrate!("../crates/fm-server/migrations")
        .run(&mut conn)
        .await?;
    conn.close().await?;
    println!("created {}", db.display());
    Ok(())
}
