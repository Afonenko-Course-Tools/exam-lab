
CREATE TABLE IF NOT EXISTS diagnostic_claims (
    claim_digest BLOB PRIMARY KEY NOT NULL,
    device_id TEXT NOT NULL UNIQUE,
    receipt TEXT,
    revoked INTEGER NOT NULL DEFAULT 0
);
