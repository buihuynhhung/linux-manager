-- Bước 1.3: trạng thái mới nhất của mỗi máy, ghi đè sau mỗi heartbeat.

CREATE TABLE machine_state (
    machine_id        INTEGER PRIMARY KEY NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    cpu_pct           REAL    NOT NULL,
    mem_used          INTEGER NOT NULL,
    mem_total         INTEGER NOT NULL,
    -- Mảng JSON [{mount, total, used}].
    disk_json         TEXT    NOT NULL,
    uptime            INTEGER NOT NULL,
    -- Mảng JSON các địa chỉ IP.
    ips_json          TEXT    NOT NULL,
    -- Mảng JSON tên người đang đăng nhập.
    logged_users_json TEXT    NOT NULL,
    updated_at        INTEGER NOT NULL
);
