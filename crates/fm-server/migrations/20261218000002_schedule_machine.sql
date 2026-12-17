-- Lịch cho một máy cụ thể. Phạm vi của lịch: machine_id (một máy), hoặc tag,
-- hoặc cả hai NULL (mọi máy). Không bao giờ có cả hai.
ALTER TABLE schedules ADD COLUMN machine_id INTEGER REFERENCES machines (id);
