-- Tài khoản trang quản lý.
CREATE TABLE users (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    username       TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    -- Chuỗi PHC của argon2id.
    password_hash  TEXT    NOT NULL,
    -- Base32. NULL: chưa thiết lập TOTP, lần đăng nhập tới buộc đổi mật khẩu
    -- và quét mã (tài khoản mới, kể cả admin đầu tiên có mật khẩu tạm).
    totp_secret    TEXT,
    -- Bước thời gian (30 giây) của mã TOTP đã dùng gần nhất: mỗi mã chỉ dùng một lần.
    totp_last_step INTEGER NOT NULL DEFAULT 0,
    role           TEXT    NOT NULL CHECK (role IN ('admin', 'viewer')),
    created_at     INTEGER NOT NULL
);

-- Session đăng nhập. Chỉ lưu SHA-256 của token trong cookie.
CREATE TABLE sessions (
    token_hash      TEXT    PRIMARY KEY,
    user_id         INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- totp: đã qua mật khẩu, chờ mã TOTP; setup: chờ thiết lập lần đầu; full: đã đăng nhập.
    stage           TEXT    NOT NULL CHECK (stage IN ('totp', 'setup', 'full')),
    -- Secret TOTP đang chờ xác nhận ở bước setup.
    setup_secret    TEXT,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL
);

CREATE INDEX sessions_user ON sessions (user_id);
