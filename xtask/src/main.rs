//! Việc phụ trợ cho dev:
//!
//! ```text
//! cargo xtask dev-db
//!     tạo lại target/dev.db từ migration của fm-server. Macro sqlx::query! đọc
//!     DATABASE_URL trong .env (trỏ tới file này) để kiểm tra SQL lúc biên dịch.
//!     Chạy lại mỗi khi thêm migration.
//! cargo xtask update-keygen --key <file>
//!     tạo khóa ký gói agent (ed25519): khóa riêng ghi vào <file> (quyền 0600,
//!     không ghi đè), khóa công khai ghi vào deploy/agent-update.pub.
//! cargo xtask sign --key <file> [--version X.Y.Z] [--out <thư mục>] <gói.deb>
//!     ký gói: ghi <gói.deb>.sig, hoặc với --out chép gói thành
//!     <thư mục>/fm-agent.deb kèm fm-agent.deb.sig (để mount vào /dist của
//!     server). Phiên bản lấy từ `dpkg-deb -f <gói> Version` nếu không chỉ rõ.
//! ```

mod sign;

use std::path::Path;

use anyhow::{Context, bail};
use sqlx::Connection;
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};

const DEV_DB: &str = "target/dev.db";

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("dev-db") => dev_db().await,
        Some("update-keygen") => sign::keygen(&args[1..]),
        Some("sign") => sign::sign(&args[1..]),
        _ => bail!(
            "usage:\n  cargo xtask dev-db\n  cargo xtask update-keygen --key <file>\n  \
             cargo xtask sign --key <file> [--version X.Y.Z] [--out <dir>] <package.deb>"
        ),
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
