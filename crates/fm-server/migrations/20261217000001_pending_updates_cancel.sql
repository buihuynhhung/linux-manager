-- Bước B: danh sách bản cập nhật đang chờ của từng máy, và trạng thái
-- `cancelled` cho lệnh admin hủy khi còn `pending`.

-- Bản cập nhật đang chờ (từ `apt list --upgradable` của agent); thay cả bộ
-- của một máy mỗi khi inventory đổi, cùng transaction với `packages`.
CREATE TABLE pending_updates (
    machine_id INTEGER NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    name       TEXT    NOT NULL,
    -- Phiên bản sẽ được cài.
    version    TEXT    NOT NULL,
    -- 1 nếu là bản vá bảo mật (nguồn đuôi `-security`).
    security   INTEGER NOT NULL
);

CREATE INDEX pending_updates_machine ON pending_updates (machine_id);

-- SQLite không sửa được CHECK: dựng lại bảng `commands` với thêm `cancelled`.
-- Không bảng nào tham chiếu `commands`, nên xóa bảng cũ là an toàn.
CREATE TABLE commands_new (
    id          TEXT    PRIMARY KEY NOT NULL,
    machine_id  INTEGER NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    action      TEXT    NOT NULL
        CHECK (action IN ('refresh', 'update', 'reboot', 'shutdown')),
    params_json TEXT,
    -- pending → sent → running → done / failed / expired; pending → cancelled.
    status      TEXT    NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'sent', 'running', 'done', 'failed', 'expired', 'cancelled')),
    created_by  INTEGER REFERENCES users (id),
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    finished_at INTEGER,
    exit_code   INTEGER,
    log         TEXT
);

INSERT INTO commands_new
    (rowid, id, machine_id, action, params_json, status, created_by, created_at,
     expires_at, finished_at, exit_code, log)
SELECT rowid, id, machine_id, action, params_json, status, created_by, created_at,
       expires_at, finished_at, exit_code, log
FROM commands;

DROP TABLE commands;
ALTER TABLE commands_new RENAME TO commands;

CREATE INDEX commands_machine_status ON commands (machine_id, status);

-- Inventory đang lưu chưa có danh sách bản cập nhật: làm hỏng hash để lần nối
-- tới (server khởi động lại sau khi nâng cấp) `welcome` đặt `want_inventory`
-- và agent gửi lại inventory đầy đủ.
UPDATE inventory SET hash = 'resend-after-migration';
