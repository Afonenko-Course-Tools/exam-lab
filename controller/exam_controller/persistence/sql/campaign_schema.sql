
CREATE TABLE IF NOT EXISTS device_campaign (
    device_id TEXT PRIMARY KEY REFERENCES devices(device_id),
    installation TEXT,
    installation_seen TEXT,
    report_observation TEXT,
    report_seen TEXT,
    guest_observation TEXT
);
CREATE TABLE IF NOT EXISTS device_support (
    device_id TEXT PRIMARY KEY REFERENCES devices(device_id),
    snapshot TEXT NOT NULL,
    received_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS teacher_roster (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    reset_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS device_recovery_keys (
    device_id TEXT PRIMARY KEY NOT NULL REFERENCES devices(device_id),
    key_id TEXT NOT NULL,
    ciphertext BLOB NOT NULL CHECK (typeof(ciphertext) = 'blob' AND length(ciphertext) = 384)
);
CREATE TABLE IF NOT EXISTS exam_places (
    exam_id TEXT NOT NULL,
    device_id TEXT NOT NULL REFERENCES devices(device_id),
    student TEXT NOT NULL,
    submission TEXT,
    PRIMARY KEY (exam_id, device_id)
);
CREATE TABLE IF NOT EXISTS device_alerts (
    device_id TEXT NOT NULL REFERENCES devices(device_id),
    alert_id TEXT NOT NULL,
    report TEXT NOT NULL,
    acknowledgement TEXT,
    acknowledged_uid INTEGER,
    cancelled INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (device_id, alert_id)
);
CREATE TABLE IF NOT EXISTS lti_guest_bindings (
    cert_id TEXT PRIMARY KEY NOT NULL,
    exam_id TEXT NOT NULL,
    device_id TEXT NOT NULL REFERENCES devices(device_id),
    revision INTEGER NOT NULL,
    boot_utc TEXT NOT NULL,
    guest_session_id TEXT NOT NULL,
    expires_utc TEXT NOT NULL,
    uid TEXT,
    student TEXT,
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'verified', 'conflict', 'revoked')),
    closed INTEGER NOT NULL DEFAULT 0,
    submission TEXT,
    UNIQUE (exam_id, device_id, revision, boot_utc, guest_session_id)
);
CREATE INDEX IF NOT EXISTS lti_guest_bindings_uid ON lti_guest_bindings (exam_id, uid);
CREATE TABLE IF NOT EXISTS lti_issued_certificates (
    cert_id TEXT PRIMARY KEY NOT NULL REFERENCES lti_guest_bindings(cert_id),
    csr_digest BLOB NOT NULL,
    leaf_der BLOB NOT NULL,
    issuer_der BLOB NOT NULL
);
