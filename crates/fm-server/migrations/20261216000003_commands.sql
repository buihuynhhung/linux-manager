-- Bước 2.1: hàng đợi lệnh. Lệnh được ghi ở đây trước rồi mới gửi xuống máy.
-- status: pending → sent → running → done / failed / expired.

CREATE TABLE commands (
    -- cmd_id (UUID dạng chuỗi có gạch nối).
    id          TEXT    PRIMARY KEY NOT NULL,
    machine_id  INTEGER NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    -- refresh | update | reboot | shutdown
    action      TEXT    NOT NULL
        CHECK (action IN ('refresh', 'update', 'reboot', 'shutdown')),
    -- JSON `params` của action; NULL với refresh.
    params_json TEXT,
    status      TEXT    NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'sent', 'running', 'done', 'failed', 'expired')),
    -- users.id; NULL khi lệnh do hệ thống hoặc CLI tạo.
    created_by  INTEGER REFERENCES users (id),
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    finished_at INTEGER,
    exit_code   INTEGER,
    log         TEXT
);

-- Lệnh đang chờ của một máy khi nó kết nối lại.
CREATE INDEX commands_machine_status ON commands (machine_id, status);
