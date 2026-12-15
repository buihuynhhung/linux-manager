-- Inventory mới nhất của mỗi máy, ghi đè khi hash thay đổi.
CREATE TABLE inventory (
    machine_id       INTEGER PRIMARY KEY REFERENCES machines (id) ON DELETE CASCADE,
    hash             TEXT    NOT NULL,
    hw_json          TEXT    NOT NULL,
    os_json          TEXT    NOT NULL,
    -- Card mạng (tên, MAC, IP), mảng JSON.
    net_json         TEXT    NOT NULL,
    updates_count    INTEGER NOT NULL,
    security_updates INTEGER NOT NULL,
    reboot_required  INTEGER NOT NULL,
    collected_at     INTEGER NOT NULL
);

-- Gói đã cài; thay cả bộ của một máy mỗi khi inventory đổi.
CREATE TABLE packages (
    machine_id INTEGER NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    name       TEXT    NOT NULL,
    version    TEXT    NOT NULL,
    source     TEXT    NOT NULL CHECK (source IN ('deb', 'snap'))
);

-- Tìm máy nào cài phần mềm X.
CREATE INDEX packages_name ON packages (name);
-- Xóa / liệt kê gói của một máy.
CREATE INDEX packages_machine ON packages (machine_id);
