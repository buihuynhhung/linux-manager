-- Cảnh báo tiến trình chiếm CPU bất thường kéo dài.

-- Tiến trình ngốn CPU nhất trong heartbeat gần nhất (JSON của
-- fm_proto::TopProcs); NULL khi agent cũ không gửi.
ALTER TABLE machine_state ADD COLUMN top_procs_json TEXT;

CREATE TABLE cpu_alerts (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    machine_id        INTEGER NOT NULL REFERENCES machines (id),
    -- process: một tiến trình chiếm CPU cao kéo dài; total: CPU toàn máy cao
    -- kéo dài (quy cho tiến trình đứng đầu lúc mở cảnh báo, nếu agent báo).
    kind              TEXT    NOT NULL CHECK (kind IN ('process', 'total')),
    pid               INTEGER,
    proc_name         TEXT,
    exe               TEXT,
    proc_user         TEXT,
    -- Lý do nghi đào coin/mã độc (exe đã xóa, chạy từ thư mục tạm…); NULL
    -- là không có dấu hiệu.
    suspicious        TEXT,
    -- Lúc CPU bắt đầu cao (theo heartbeat), lúc mở cảnh báo, lần cuối còn
    -- cao, lúc đóng (NULL là đang mở). Unix giây.
    started_at        INTEGER NOT NULL,
    opened_at         INTEGER NOT NULL,
    last_hot_at       INTEGER NOT NULL,
    ended_at          INTEGER,
    -- %CPU (của tiến trình với process, của máy với total) qua các heartbeat.
    cpu_sum           REAL    NOT NULL,
    samples           INTEGER NOT NULL CHECK (samples > 0),
    cpu_peak          REAL    NOT NULL,
    ack_by            INTEGER REFERENCES users (id),
    ack_at            INTEGER,
    CHECK (kind = 'total' OR (pid IS NOT NULL AND proc_name IS NOT NULL)),
    CHECK ((ack_by IS NULL) = (ack_at IS NULL))
);
CREATE INDEX cpu_alerts_machine ON cpu_alerts (machine_id, ended_at);

-- Tiến trình được phép chiếm CPU (trình biên dịch, phần mềm render…): không
-- mở cảnh báo, trừ khi tiến trình có dấu hiệu đáng ngờ.
CREATE TABLE cpu_alert_ignores (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    -- Tên tiến trình, so không phân biệt hoa thường.
    proc_name  TEXT    NOT NULL,
    -- Chỉ máy có tag này; NULL là mọi máy.
    tag        TEXT,
    created_by INTEGER NOT NULL REFERENCES users (id),
    created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX cpu_alert_ignores_name_tag
    ON cpu_alert_ignores (proc_name COLLATE NOCASE, COALESCE(tag, ''));
