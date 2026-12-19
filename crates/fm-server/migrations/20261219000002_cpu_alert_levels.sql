-- Mức cảnh báo CPU: info (chỉ ghi nhận: người dùng đang làm việc, hoặc công
-- cụ lập trình), warn (cần chú ý), suspicious (có dấu hiệu đào coin/mã độc).
ALTER TABLE cpu_alerts ADD COLUMN level TEXT NOT NULL DEFAULT 'warn'
    CHECK (level IN ('info', 'warn', 'suspicious'));
UPDATE cpu_alerts SET level = 'suspicious' WHERE suspicious IS NOT NULL;
