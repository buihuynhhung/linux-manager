-- Tự cập nhật bản vá bảo mật khi máy rảnh.

-- Mức hoạt động của người dùng trong heartbeat gần nhất (JSON của
-- fm_proto::UserActivity); NULL khi agent cũ không gửi.
ALTER TABLE machine_state ADD COLUMN user_activity_json TEXT;
-- unattended-upgrades của Ubuntu có tự cài bản vá hằng ngày không (0/1);
-- NULL khi agent cũ không gửi.
ALTER TABLE inventory ADD COLUMN auto_upgrades INTEGER;

-- Chính sách: máy trong phạm vi có bản vá bảo mật mà đang rảnh thì server
-- tạo lệnh `update` (security, ưu tiên thấp) nhân danh người tạo.
CREATE TABLE auto_update_policies (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT    NOT NULL,
    -- Phạm vi giống schedules: tag, hoặc một máy, hoặc cả hai NULL (mọi máy).
    tag              TEXT,
    machine_id       INTEGER REFERENCES machines (id),
    -- Người dùng không thao tác (hoặc khóa màn hình, hoặc không ai đăng
    -- nhập) và CPU dưới cpu_max suốt idle_min phút.
    idle_min         INTEGER NOT NULL CHECK (idle_min BETWEEN 5 AND 120),
    cpu_max          INTEGER NOT NULL CHECK (cpu_max BETWEEN 5 AND 90),
    -- Khung giờ cho phép (phút từ 00:00 theo tz_offset_min); cả hai NULL là
    -- mọi lúc. start > end là khung qua nửa đêm.
    window_start_min INTEGER CHECK (window_start_min BETWEEN 0 AND 1439),
    window_end_min   INTEGER CHECK (window_end_min BETWEEN 0 AND 1439),
    tz_offset_min    INTEGER NOT NULL CHECK (tz_offset_min BETWEEN -720 AND 840),
    enabled          INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_by       INTEGER NOT NULL REFERENCES users (id),
    created_at       INTEGER NOT NULL,
    CHECK (tag IS NULL OR machine_id IS NULL),
    CHECK ((window_start_min IS NULL) = (window_end_min IS NULL)),
    CHECK (window_start_min IS NULL OR window_start_min <> window_end_min)
);
