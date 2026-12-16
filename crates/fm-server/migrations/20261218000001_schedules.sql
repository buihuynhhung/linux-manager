-- Lịch bảo trì: tạo cùng một lệnh cho mọi máy (hoặc các máy có một tag) vào
-- giờ cố định trong các ngày đã chọn của tuần.
CREATE TABLE schedules (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT    NOT NULL,
    -- Một trong 4 action cố định; tham số giống bảng commands.
    action        TEXT    NOT NULL
        CHECK (action IN ('refresh', 'update', 'reboot', 'shutdown')),
    params_json   TEXT,
    -- NULL: mọi máy chưa thu hồi; khác NULL: chỉ máy có tag này.
    tag           TEXT,
    -- Bit 0 = thứ Hai … bit 6 = Chủ nhật.
    weekdays      INTEGER NOT NULL CHECK (weekdays BETWEEN 1 AND 127),
    -- Giờ chạy, số phút từ 00:00 theo giờ địa phương.
    time_min      INTEGER NOT NULL CHECK (time_min BETWEEN 0 AND 1439),
    -- Múi giờ của trình duyệt lúc tạo lịch (phút lệch so với UTC).
    tz_offset_min INTEGER NOT NULL CHECK (tz_offset_min BETWEEN -720 AND 840),
    enabled       INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    -- Lệnh do lịch tạo mang tên người tạo lịch.
    created_by    INTEGER NOT NULL REFERENCES users (id),
    created_at    INTEGER NOT NULL,
    -- Lần chạy (theo giờ dự kiến) gần nhất; chống chạy lặp.
    last_run_at   INTEGER
);
