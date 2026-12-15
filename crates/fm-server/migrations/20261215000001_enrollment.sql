-- Bước 1.2: máy, token đăng ký và audit log.
-- Thời gian lưu dạng Unix giây (INTEGER).

CREATE TABLE machines (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname         TEXT    NOT NULL,
    -- SHA-256 (hex) của chứng chỉ client; NULL khi đã thu hồi.
    cert_fingerprint TEXT    UNIQUE,
    -- Mảng JSON các tag.
    tags             TEXT    NOT NULL DEFAULT '[]',
    enrolled_at      INTEGER NOT NULL,
    last_seen        INTEGER,
    online           INTEGER NOT NULL DEFAULT 0,
    agent_version    TEXT
);

CREATE TABLE enroll_tokens (
    -- SHA-256 (hex) của phần bí mật; không lưu token gốc.
    token_hash TEXT    PRIMARY KEY NOT NULL,
    expires_at INTEGER NOT NULL,
    -- Máy đã dùng token; khác NULL nghĩa là token đã hết lượt.
    used_by    INTEGER REFERENCES machines (id)
);

CREATE TABLE audit_log (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      INTEGER NOT NULL,
    -- NULL khi thao tác đến từ CLI trên server hoặc từ hệ thống.
    user_id INTEGER,
    action  TEXT    NOT NULL,
    target  TEXT,
    -- JSON.
    detail  TEXT
);

-- audit_log chỉ được thêm, không sửa, không xóa.
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
