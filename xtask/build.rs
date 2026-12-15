// Biên dịch lại khi thêm hoặc sửa migration (sqlx::migrate! nhúng chúng lúc build).
fn main() {
    println!("cargo:rerun-if-changed=../crates/fm-server/migrations");
}
