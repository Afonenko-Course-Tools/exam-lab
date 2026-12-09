
CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    token_digest BLOB NOT NULL,
    last_seen TEXT,
    latest_report TEXT,
    last_applied TEXT
);
CREATE TABLE IF NOT EXISTS assignments (
    device_id TEXT NOT NULL REFERENCES devices(device_id),
    revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 2147483647),
    exam_id TEXT,
    PRIMARY KEY (device_id, revision)
);
