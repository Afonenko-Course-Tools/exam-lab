
CREATE TABLE IF NOT EXISTS lti_certificate_aliases (
    cert_id TEXT PRIMARY KEY, canonical_cert_id TEXT NOT NULL, expires_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS exam_windows (
    exam_id TEXT PRIMARY KEY, started_utc TEXT NOT NULL, ends_utc TEXT NOT NULL, ended_utc TEXT,
    auto_version TEXT
);
CREATE TABLE IF NOT EXISTS selected_exam_windows (
    exam_id TEXT PRIMARY KEY REFERENCES exam_windows(exam_id)
);
CREATE TABLE IF NOT EXISTS device_boots (
    device_id TEXT PRIMARY KEY REFERENCES devices(device_id),
    boot_utc TEXT NOT NULL, observed_utc TEXT NOT NULL, received_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS assignment_boots (
    device_id TEXT NOT NULL REFERENCES devices(device_id), revision INTEGER NOT NULL,
    boot_utc TEXT NOT NULL, PRIMARY KEY (device_id, revision)
);
CREATE TABLE IF NOT EXISTS device_readiness (
    device_id TEXT PRIMARY KEY REFERENCES devices(device_id),
    observation TEXT NOT NULL,
    last_machine_confirmation TEXT,
    last_guest_confirmation TEXT,
    guest_confirmed INTEGER NOT NULL DEFAULT 0
);
