# CLAUDE.md — fleet-manager

Hệ thống quản lý máy Ubuntu viết bằng Rust: `fm-server` (một binary, chạy trong Docker Compose, có web UI và SQLite nhúng) và `fm-agent` (một binary chạy bằng systemd trên mỗi máy trạm). Quy mô dưới 50 máy, một số máy ở xa nối về qua VPN.

## Nguồn sự thật

- Thiết kế đầy đủ nằm ở `docs/DESIGN.md`. Đọc file này trước khi bắt đầu bất kỳ việc gì.
- Nếu code cần đi khác thiết kế, dừng lại và hỏi trước. Không tự ý đổi kiến trúc, giao thức hay lược đồ DB.
- Khi một quyết định thiết kế thay đổi, cập nhật `docs/DESIGN.md` trong cùng commit.

## Cấu trúc repo

```
Cargo.toml            # workspace
crates/
  fm-proto/           # kiểu tin nhắn dùng chung (serde), không phụ thuộc tokio
  fm-agent/           # agent
  fm-server/          # server + web UI
    migrations/       # migration sqlx
    templates/        # askama
    static/           # htmx, css (nhúng bằng rust-embed)
deploy/
  docker-compose.yml
  Dockerfile.server
  fm-agent.service
docs/
  DESIGN.md
  PROMPTS.md
xtask/                # việc phụ cho dev: `cargo xtask dev-db`
```

## Stack đã chốt

- Agent: `tokio`, `tokio-tungstenite`, `rustls`, `serde`/`serde_json`, `sysinfo`, `tracing`.
- Server: `axum`, `rustls`, `sqlx` (SQLite, chế độ WAL), `askama`, `rust-embed`, `argon2`, `totp-rs`, `tracing`. Bước 1.5 thêm `qrcodegen` (vẽ mã QR TOTP bằng SVG), bật feature `form`/`query` của axum và `http2` của hyper/hyper-util.
- Proto (`fm-proto`): `serde`, `thiserror`, `uuid` (feature `serde`, cho `cmd_id`).
- Chung cho agent và server (thêm ở bước 1.2): `tokio-rustls`, `rcgen` (CA, CSR, ký chứng chỉ), `ring` (SHA-256, số ngẫu nhiên; rustls dùng provider ring, không dùng aws-lc-rs), `hyper`/`hyper-util`/`http-body-util`, `tracing-subscriber` (fmt), `time`. Agent thêm `toml`, và `futures-util` (bước 1.3, SinkExt/StreamExt cho WebSocket). CLI tự parse, không dùng `clap`.
- `tokio-tungstenite` giữ cùng phiên bản với bản mà `axum` (feature `ws`) dùng, để chỉ build một bản `tungstenite`.
- Front-end: HTML render phía server + htmx. Không dùng Node, React hay bundler. htmx 2.0.11 nằm sẵn ở `crates/fm-server/static/htmx.min.js` (SHA-256 ghi trong DESIGN.md); JS riêng chỉ ở `static/app.js`, không có script inline (CSP chặn).
- Không thêm dependency ngoài danh sách trên khi chưa hỏi. Khi đề xuất thêm, nêu lý do và kích thước ảnh hưởng.

## Quy tắc bắt buộc

- Agent chỉ thực thi 4 action cố định: `refresh`, `update`, `reboot`, `shutdown`. Tuyệt đối không có đường nào chạy shell hay lệnh tùy ý từ server.
- Mọi tham số từ mạng phải được kiểm tra kiểu và phạm vi (ví dụ `delay_min` trong 0–30).
- Không `unwrap()`/`expect()` trong code chạy thật; dùng `anyhow` ở binary, `thiserror` ở thư viện.
- Mọi thao tác của admin ghi vào `audit_log`.
- Không log bí mật: khóa riêng, token đăng ký, mật khẩu, TOTP secret.
- Truy vấn SQL dùng macro `sqlx::query!`/`query_as!` để kiểm tra lúc biên dịch.

## DB mẫu cho `sqlx::query!`

Macro `sqlx::query!` kiểm tra SQL trên `target/dev.db` (đường dẫn đặt trong `.env`). Clone mới hoặc thêm migration thì chạy trước:

```bash
cargo xtask dev-db
```

## Trước mỗi commit

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Cả ba phải sạch. Commit nhỏ, mỗi commit một việc, message tiếng Anh dạng `feat(agent): ...`, `fix(server): ...`.

## Cách làm việc

- Làm theo từng bước trong `docs/PROMPTS.md`. Xong một bước thì dừng, tóm tắt đã làm gì, cách kiểm tra, rồi chờ xác nhận mới làm bước tiếp.
- Code cần quyền root hoặc tác động hệ thống thật (apt, systemctl, reboot) phải đi qua một trait để test được bằng bản giả. Không bao giờ chạy lệnh reboot/shutdown/apt thật trên máy dev khi test.
- Viết test cho: serialize giao thức, logic presence/timeout, hàng đợi lệnh và hạn chót, parse `/var/lib/dpkg/status`, chống chạy lặp theo `cmd_id`.
