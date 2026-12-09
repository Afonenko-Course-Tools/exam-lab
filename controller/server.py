import argparse
import base64
from contextlib import closing, contextmanager, nullcontext
from datetime import datetime, timedelta, timezone
import errno
import fcntl
import hashlib
from html import escape
from http import HTTPStatus
from http.client import HTTPException, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import json
import math
from ipaddress import IPv4Address
import os
from pathlib import Path
import pwd
import re
import secrets
import sqlite3
import ssl
import stat
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import monotonic
import unicodedata
from uuid import uuid4
from urllib.parse import urlencode, urlsplit
from zipfile import is_zipfile

from teacher_access import serve_teacher


POLL_PATH = "/exam/v1/poll"
ENROLLMENT_PATH = "/install/enroll"


def enrollment_client_allowed(addresses):
    # Only the authenticated loopback proxy may supply this canonical TCP peer.
    if len(addresses) != 1:
        return False
    try:
        address = IPv4Address(addresses[0])
    except (ValueError, TypeError):
        return False
    return str(address) == addresses[0] and address.packed[0] == 10


RECOVERY_KEY_PATH = "/install/recovery-key"
RECOVERY_KEY_ID = re.compile(r"[0-9a-f]{64}")
SSH_HOST_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
RECOVERY_CIPHERTEXT_BYTES = 384
MAX_RECOVERY_BODY = 1024
ENROLLMENT_CLAIM = re.compile(r"[0-9a-f]{64}")
ENROLLMENT_KEY = re.compile(rb"[0-9]{3,8} [A-Za-z0-9_.-]+ [A-Za-z0-9.:/_-]+ [A-Fa-f0-9]{64}")
DIAGNOSTIC_DEVICE_ID = re.compile(r"diag-[0-9a-f]{32}")
WAZUH_AGENT_ID = re.compile(r"(?!0+\Z)[0-9]{3,8}")
WAZUH_API_TOKEN = re.compile(r"[A-Za-z0-9._-]{1,4096}")
MAX_ENROLLMENT_RECEIPT = 16384
FILE_TRACE_EXAM_PREFIX = "file-trace-"
TEACHER_PATH = "/exam/teacher/readiness"
TEACHER_PROXY_HEADER = "X-Exam-Teacher-Proxy"
LTI_BINDING_PATH = "/exam/internal/lti-binding"
LTI_CERTIFICATE_PATH = "/exam/v1/lti-certificate"
LTI_CERTIFICATE_LIFETIME = timedelta(minutes=15)
LTI_CERT_ID = re.compile(r"[a-f0-9]{64}:(?:[0-9A-F]{2}){1,20}")
LTI_UID = re.compile(r"gw-[a-f0-9]{64}@example\.invalid")
LTI_BEARER = re.compile(r"Bearer ([a-f0-9]{64})", re.ASCII)
MAX_BODY = 4096
MAX_REVISION = 2_147_483_647
READINESS_TIMEOUT = 45
READINESS_CLOCK_SKEW = 5
IDENTIFIER = re.compile(r"[A-Za-z0-9._-]{1,64}")
REASON = re.compile(r"[a-z0-9-]{1,64}")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+\-]{0,63}")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
UTC_MILLIS = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z")
BEARER = re.compile(r"Bearer ([A-Za-z0-9_-]{43})", re.IGNORECASE | re.ASCII)
TEACHER_PROXY_TOKEN = re.compile(r"[0-9a-f]{64}")
OUTCOMES = ("applied", "source-applied", "blocked", "error", "overridden")
ASSIGNMENT_FIELDS = {"revision", "mode", "examId"}
RESULT_FIELDS = ASSIGNMENT_FIELDS | {"outcome", "reason", "fullReady", "observedUtc"}
READINESS_FIELDS = {"revision", "bootUtc", "observedUtc", "machineReady", "guestSessionId"}
SESSION_FIELDS = ("revision", "bootUtc", "guestSessionId")
ALERT_FIELDS = set(SESSION_FIELDS) | {
    "alertId", "reason", "phase", "receivedUtc", "shownUtc", "acknowledgedUtc", "acknowledgedBy", "acknowledgementId",
}
ALERT_TARGET_FIELDS = (*SESSION_FIELDS, "alertId")
ALERT_ACK_TIMEOUT = 90
CAMPAIGN_SCHEMA = """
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
"""
READINESS_SCHEMA = """
CREATE TABLE IF NOT EXISTS lti_certificate_aliases (
    cert_id TEXT PRIMARY KEY, canonical_cert_id TEXT NOT NULL, expires_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS exam_windows (
    exam_id TEXT PRIMARY KEY, started_utc TEXT NOT NULL, ends_utc TEXT NOT NULL, ended_utc TEXT,
    auto_version TEXT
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
"""
SCHEMA = """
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
""" + READINESS_SCHEMA + CAMPAIGN_SCHEMA
DIAGNOSTIC_ENROLLMENT_SCHEMA = """
CREATE TABLE IF NOT EXISTS diagnostic_claims (
    claim_digest BLOB PRIMARY KEY NOT NULL,
    device_id TEXT NOT NULL UNIQUE,
    receipt TEXT,
    revoked INTEGER NOT NULL DEFAULT 0
);
"""


class RequestError(ValueError):
    pass


class CertificateUnavailable(ValueError):
    pass


def read_issuer_file(directory_fd, filename):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(filename, flags, dir_fd=directory_fd), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("Файлы удостоверяющего центра должны принадлежать контроллеру и иметь права 0600 или строже")
        data = source.read(16385)
    if not data or len(data) > 16384:
        raise ValueError("Недопустимый размер файла удостоверяющего центра")
    return data


class GuestCertificateIssuer:
    """Dedicated client-only CA, enabled explicitly for automatic LTI."""

    def __init__(self, path):
        try:
            from cryptography import x509
            from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
        except ImportError:
            raise ValueError("Для выдачи сертификатов требуется библиотека cryptography") from None

        directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ValueError("Каталог удостоверяющего центра должен быть закрытым и принадлежать контроллеру")
            key = serialization.load_pem_private_key(read_issuer_file(directory, "client-ca.key"), password=None)
            ca = x509.load_pem_x509_certificate(read_issuer_file(directory, "client-ca.crt"))
        except (TypeError, UnsupportedAlgorithm, ValueError):
            raise ValueError("Не удалось загрузить удостоверяющий центр Guest") from None
        finally:
            os.close(directory)

        try:
            constraints = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
            usage = ca.extensions.get_extension_for_class(x509.KeyUsage).value
            ca.verify_directly_issued_by(ca)
            if (not constraints.ca or constraints.path_length != 0 or not usage.key_cert_sign
                    or not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048
                    or key.public_key() != ca.public_key()):
                raise ValueError("Неверные параметры выделенного CA")
        except (x509.ExtensionNotFound, InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
            raise ValueError("Не подтверждён выделенный удостоверяющий центр Guest") from None
        self.x509, self.hashes, self.serialization, self.rsa = x509, hashes, serialization, rsa
        self.request_errors = (TypeError, UnsupportedAlgorithm, ValueError)
        self.ca, self.key = ca, key
        self.issuer_der = ca.public_bytes(serialization.Encoding.DER)
        self.issuer_id = hashlib.sha256(self.issuer_der).hexdigest()

    def issue(self, csr, now):
        x509 = self.x509
        try:
            request = x509.load_pem_x509_csr(csr)
            public_key = request.public_key()
            subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "ExamLab Guest")])
            if (request.subject != subject or not isinstance(public_key, self.rsa.RSAPublicKey)
                    or public_key.key_size != 2048 or public_key.public_numbers().e != 65537
                    or not isinstance(request.signature_hash_algorithm, self.hashes.SHA256)
                    or not request.is_signature_valid):
                raise ValueError("invalid-csr")
        except self.request_errors:
            raise RequestError("invalid-csr") from None

        expires = (now + LTI_CERTIFICATE_LIFETIME).replace(microsecond=0)
        if self.ca.not_valid_before_utc > now or self.ca.not_valid_after_utc <= expires:
            raise CertificateUnavailable("Недопустимый срок действия удостоверяющего центра Guest")
        starts = max(now.replace(microsecond=0) - timedelta(minutes=1), self.ca.not_valid_before_utc)
        serial = x509.random_serial_number()
        leaf = (
            x509.CertificateBuilder().subject_name(subject).issuer_name(self.ca.subject).public_key(public_key)
            .serial_number(serial).not_valid_before(starts).not_valid_after(expires)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.ca.public_key()), critical=False)
            .sign(self.key, self.hashes.SHA256())
        )
        serial_hex = serial.to_bytes((serial.bit_length() + 7) // 8, "big").hex().upper()
        return f"{self.issuer_id}:{serial_hex}", leaf.public_bytes(self.serialization.Encoding.DER), expires


def valid_code(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def utc_now():
    return datetime.now(timezone.utc)


def iso_utc(value):
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_utc(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def assignment(row):
    exam_id = row["exam_id"]
    return {"revision": row["revision"], "mode": "normal" if exam_id is None else "exam", "examId": exam_id}


def unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise RequestError("invalid-json")
        obj[key] = value
    return obj


def valid_utc(value):
    if not valid_code(UTC_MILLIS, value):
        return False
    try:
        parse_utc(value)
    except ValueError:
        return False
    return True


def parse_readiness(obj, revision):
    if (
        not isinstance(obj, dict) or obj.keys() != READINESS_FIELDS
        or type(obj["revision"]) is not int or obj["revision"] != revision
        or not valid_utc(obj["bootUtc"]) or not valid_utc(obj["observedUtc"])
        or obj["observedUtc"] < obj["bootUtc"]
        or type(obj["machineReady"]) is not bool
        or (obj["guestSessionId"] is not None and not valid_code(IDENTIFIER, obj["guestSessionId"]))
    ):
        raise RequestError("invalid-readiness")
    return obj


def valid_text(value, limit):
    return (
        isinstance(value, str) and 0 < len(value) <= limit and value == value.strip()
        and all(unicodedata.category(char)[0] != "C" for char in value)
    )


def parse_alert(obj):
    if not isinstance(obj, dict) or obj.keys() != ALERT_FIELDS:
        raise RequestError("invalid-alert")
    phase = obj["phase"]
    shown = obj["shownUtc"]
    acknowledged = obj["acknowledgedUtc"]
    if (
        not valid_code(UUID, obj["alertId"])
        or type(obj["revision"]) is not int or not 1 <= obj["revision"] <= MAX_REVISION
        or not valid_utc(obj["bootUtc"]) or not valid_code(IDENTIFIER, obj["guestSessionId"])
        or not valid_code(REASON, obj["reason"]) or not valid_utc(obj["receivedUtc"])
        or obj["receivedUtc"] < obj["bootUtc"] or phase not in ("received", "shown", "acknowledged")
        or (shown is not None and (not valid_utc(shown) or shown < obj["receivedUtc"]))
        or (phase == "received" and shown is not None) or (phase == "shown" and shown is None)
    ):
        raise RequestError("invalid-alert")
    if phase == "acknowledged":
        if (
            not valid_utc(acknowledged) or acknowledged < (shown or obj["receivedUtc"])
            or not valid_text(obj["acknowledgedBy"], 128)
            or (obj["acknowledgementId"] is not None and not valid_code(UUID, obj["acknowledgementId"]))
        ):
            raise RequestError("invalid-alert")
    elif any(obj[field] is not None for field in ("acknowledgedUtc", "acknowledgedBy", "acknowledgementId")):
        raise RequestError("invalid-alert")
    return obj


def parse_client(obj, readiness):
    required = {"installation", "guestState", "alert"}
    if not isinstance(obj, dict) or not required <= obj.keys() <= required | {"support"}:
        raise RequestError("invalid-client-report")
    install = obj["installation"]
    if install is not None and (
        not isinstance(install, dict) or install.keys() != {"version", "completedUtc"}
        or not valid_code(VERSION, install["version"]) or not valid_utc(install["completedUtc"])
    ):
        raise RequestError("invalid-installation-report")
    state = obj["guestState"]
    if (
        state not in (None, "present", "absent", "unknown")
        or (state in ("present", "absent") and (
            readiness is None or (readiness["guestSessionId"] is not None) != (state == "present")
        ))
    ):
        raise RequestError("invalid-guest-observation")
    if obj["alert"] is not None:
        parse_alert(obj["alert"])
    if "support" in obj:
        support = obj["support"]
        status_fields = {"computerName", "autoLogon", "console"}
        if (
            not isinstance(support, dict) or not status_fields <= support.keys() <= status_fields | {"sshFingerprint", "adminName", "usersSignedOut"}
            or not valid_code(IDENTIFIER, support["computerName"])
            or support["autoLogon"] not in ("enabled", "disabled", "not-configured", "unknown")
            or support["console"] not in ("guest-present", "guest-absent", "unknown")
            or (state in ("present", "absent") and support["console"] != f"guest-{state}")
            or ("sshFingerprint" in support and not valid_code(SSH_HOST_FINGERPRINT, support["sshFingerprint"]))
            or ("adminName" in support and not valid_text(support["adminName"], 64))
            or ("usersSignedOut" in support and type(support["usersSignedOut"]) is not bool)
        ):
            raise RequestError("invalid-support-report")
    return obj


def parse_poll(payload):
    try:
        obj = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_keys)
    except (ValueError, RecursionError) as error:
        raise RequestError("invalid-json") from error
    if not isinstance(obj, dict) or not {"deviceId", "result"} <= obj.keys() <= {"deviceId", "result", "readiness", "client"}:
        raise RequestError("invalid-request")
    device_id = obj["deviceId"]
    if not valid_code(IDENTIFIER, device_id):
        raise RequestError("invalid-device-id")
    result = obj["result"]
    if result is None:
        if "readiness" in obj:
            raise RequestError("invalid-readiness")
        return device_id, result, None, parse_client(obj["client"], None) if "client" in obj else None
    if not isinstance(result, dict) or result.keys() != RESULT_FIELDS:
        raise RequestError("invalid-result")
    revision = result["revision"]
    mode = result["mode"]
    exam_id = result["examId"]
    outcome = result["outcome"]
    reason = result["reason"]
    observed = result["observedUtc"]
    ready = result["fullReady"]
    if (
        type(revision) is not int or not 1 <= revision <= MAX_REVISION
        or mode not in ("normal", "exam")
        or (exam_id is not None if mode == "normal" else not valid_code(IDENTIFIER, exam_id))
        or outcome not in OUTCOMES
        or (outcome == "overridden" and mode != "exam")
        or (reason is not None if outcome == "applied" else not valid_code(REASON, reason))
        or type(ready) is not bool
        or (mode == "exam" and outcome == "applied" and not ready)
        or (outcome != "applied" and ready)
        or not valid_utc(observed)
    ):
        raise RequestError("invalid-result")
    readiness = parse_readiness(obj["readiness"], revision) if "readiness" in obj else None
    return device_id, result, readiness, parse_client(obj["client"], readiness) if "client" in obj else None


def connect(path, create=False, *, read_only=False):
    mode = "rwc" if create else "rw"
    if read_only:
        mode = "ro"
    db = sqlite3.connect(f"{path.as_uri()}?mode={mode}", uri=True)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def migrate_exam_windows(db):
    if "auto_version" not in {row["name"] for row in db.execute("PRAGMA table_info(exam_windows)")}:
        db.execute("ALTER TABLE exam_windows ADD COLUMN auto_version TEXT")
        db.commit()


def migrate_assignment_history(db):
    """Remove the legacy uniqueness constraint without discarding history."""
    indexes = db.execute("PRAGMA index_list(assignments)").fetchall()
    legacy = any(row["unique"] and [column["name"] for column in db.execute(
        f"PRAGMA index_info({row['name']!r})")] == ["device_id", "exam_id"] for row in indexes)
    if not legacy:
        return
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("""CREATE TABLE assignments_new (
            device_id TEXT NOT NULL REFERENCES devices(device_id),
            revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 2147483647),
            exam_id TEXT, PRIMARY KEY (device_id, revision))""")
        db.execute("INSERT INTO assignments_new SELECT device_id, revision, exam_id FROM assignments")
        db.execute("DROP TABLE assignments")
        db.execute("ALTER TABLE assignments_new RENAME TO assignments")
        db.commit()
    except Exception:
        db.rollback()
        raise


def device_row(db, device_id):
    return db.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()


def current_assignment(db, device_id):
    return assignment(db.execute(
        "SELECT revision, exam_id FROM assignments WHERE device_id = ? ORDER BY revision DESC LIMIT 1",
        (device_id,),
    ).fetchone())


def token_digest(token):
    return hashlib.sha256(token.encode("ascii")).digest()


def authenticated_device(db, device_id, token):
    device = device_row(db, device_id)
    expected = bytes(32) if device is None else device["token_digest"]
    if not secrets.compare_digest(expected, token_digest(token)) or device is None:
        raise PermissionError("invalid-credentials")
    return device


def register(db, device_id, rotate=False):
    db.execute("BEGIN IMMEDIATE")
    exists = device_row(db, device_id) is not None
    token = secrets.token_urlsafe(32)
    if rotate:
        if not exists:
            raise ValueError("Устройство не зарегистрировано")
        db.execute("UPDATE devices SET token_digest = ? WHERE device_id = ?", (token_digest(token), device_id))
        db.execute(
            """UPDATE lti_guest_bindings SET state = 'revoked', closed = 1, submission = NULL
               WHERE device_id = ? AND closed = 0""", (device_id,),
        )
    else:
        if exists:
            raise ValueError("Устройство уже зарегистрировано")
        db.execute("INSERT INTO devices (device_id, token_digest) VALUES (?, ?)", (device_id, token_digest(token)))
        db.execute("INSERT INTO assignments VALUES (?, 1, NULL)", (device_id,))
    return token


def assign(db, device_id, exam_id):
    db.execute("BEGIN IMMEDIATE")
    return assign_locked(db, device_id, exam_id)


def assign_locked(db, device_id, exam_id, *, force=False):
    if device_row(db, device_id) is None:
        raise ValueError("Устройство не зарегистрировано")
    current = current_assignment(db, device_id)
    if current["examId"] == exam_id and not force:
        return current
    if current["revision"] == MAX_REVISION:
        raise ValueError("Исчерпаны номера назначений")
    db.execute("INSERT INTO assignments VALUES (?, ?, ?)", (device_id, current["revision"] + 1, exam_id))
    if exam_id is not None:
        boot = db.execute("SELECT boot_utc FROM device_boots WHERE device_id = ?", (device_id,)).fetchone()
        if boot:
            db.execute("INSERT INTO assignment_boots VALUES (?, ?, ?)",
                       (device_id, current["revision"] + 1, boot["boot_utc"]))
    return current_assignment(db, device_id)


def assignment_boot(db, device_id, revision):
    row = db.execute("SELECT boot_utc FROM assignment_boots WHERE device_id = ? AND revision = ?",
                     (device_id, revision)).fetchone()
    return row["boot_utc"] if row else None


def observation_age(observed_utc, now):
    return (now - parse_utc(observed_utc)).total_seconds()


def newer_report(previous_json, result, now):
    if result["outcome"] != "overridden" and observation_age(result["observedUtc"], now) < -READINESS_CLOCK_SKEW:
        return False
    if previous_json is None:
        return True
    previous = json.loads(previous_json)
    if result["revision"] != previous["revision"]:
        return result["revision"] > previous["revision"]
    if previous["outcome"] == "overridden" and result["outcome"] != "overridden":
        return False
    if result["outcome"] == "overridden" and previous["outcome"] != "overridden":
        return True
    if previous["outcome"] != "overridden" and observation_age(previous["observedUtc"], now) < -READINESS_CLOCK_SKEW:
        return True
    return result["observedUtc"] > previous["observedUtc"]


def machine_report_matches(report, active):
    return (
        report is not None and active["mode"] == "exam"
        and report["revision"] == active["revision"]
        and (report["outcome"] == "applied" or (
            report["outcome"] == "source-applied" and report["reason"] == "machine-policies-only"
        ))
    )


def elapsed_seconds(timestamp, now):
    return max(0, int((now - parse_utc(timestamp)).total_seconds()))


def fresh_observation(observation, now, stale_after=READINESS_TIMEOUT):
    age = observation_age(observation["observedUtc"], now)
    if not -READINESS_CLOCK_SKEW <= age < stale_after:
        return False
    received = observation.get("receivedUtc")
    return received is None or elapsed_seconds(received, now) < stale_after


def observation_matches_report(observation, report, active):
    return (
        machine_report_matches(report, active)
        and observation["proofObservedUtc"] == report["observedUtc"]
    )


def read_readiness(db, device_id):
    return db.execute("SELECT * FROM device_readiness WHERE device_id = ?", (device_id,)).fetchone()


def record_readiness(db, device_id, active, latest_report, result, readiness, now):
    row = read_readiness(db, device_id)
    previous = json.loads(row["observation"]) if row else None
    if (
        readiness is None or readiness["revision"] != active["revision"]
        or not fresh_observation(readiness, now)
        or (previous and previous["revision"] == readiness["revision"] and (
            readiness["bootUtc"], readiness["observedUtc"]
        ) <= (previous["bootUtc"], previous["observedUtc"]))
    ):
        if previous and previous["machineReady"] and not observation_matches_report(previous, latest_report, active):
            previous["machineReady"] = False
            db.execute(
                "UPDATE device_readiness SET observation = ?, guest_confirmed = 0 WHERE device_id = ?",
                (json.dumps(previous), device_id),
            )
        return

    machine_ready = (
        readiness["machineReady"] and machine_report_matches(latest_report, active)
        and all(latest_report[key] == result[key] for key in RESULT_FIELDS)
        and readiness["bootUtc"] <= result["observedUtc"] <= readiness["observedUtc"]
    )
    received = iso_utc(now)
    observation = {
        **readiness, "machineReady": machine_ready, "receivedUtc": received,
        "proofObservedUtc": result["observedUtc"] if machine_ready else None,
    }
    machine_confirmation = row["last_machine_confirmation"] if row else None
    if machine_ready:
        machine_confirmation = json.dumps({
            "revision": readiness["revision"], "bootUtc": readiness["bootUtc"],
            "observedUtc": readiness["observedUtc"], "receivedUtc": received,
        })
    # Согласие преподавателя действует только при непрерывном наблюдении того же сеанса.
    guest_confirmed = bool(
        machine_ready and row and row["guest_confirmed"] and previous["machineReady"]
        and all(previous[key] == readiness[key] for key in ("revision", "bootUtc", "guestSessionId"))
        and fresh_observation(previous, now)
    )
    db.execute(
        """INSERT INTO device_readiness (device_id, observation, last_machine_confirmation, guest_confirmed)
           VALUES (?, ?, ?, ?)
           ON CONFLICT (device_id) DO UPDATE SET observation = excluded.observation,
               last_machine_confirmation = excluded.last_machine_confirmation, guest_confirmed = excluded.guest_confirmed""",
        (device_id, json.dumps(observation), machine_confirmation, guest_confirmed),
    )


def same_fields(left, right, fields):
    return all(left[key] == right[key] for key in fields)


def matches_alert_session(alert, observation):
    return observation["state"] == "present" and same_fields(alert, observation, SESSION_FIELDS)


def record_alert(db, device_id, report, observation):
    alert_id = report["alertId"]
    row = db.execute("SELECT * FROM device_alerts WHERE device_id = ? AND alert_id = ?", (device_id, alert_id)).fetchone()
    if row is None:
        if not observation or not matches_alert_session(report, observation) or report["acknowledgementId"] is not None:
            return None
        db.execute("INSERT INTO device_alerts (device_id, alert_id, report) VALUES (?, ?, ?)",
                   (device_id, alert_id, json.dumps(report)))
        return report

    previous = json.loads(row["report"])
    if not same_fields(previous, report, (*ALERT_TARGET_FIELDS, "receivedUtc", "reason")):
        return None
    if previous["phase"] == "acknowledged":
        return previous
    if previous["shownUtc"] is not None and report["shownUtc"] != previous["shownUtc"]:
        return previous
    acknowledgement_id = report["acknowledgementId"]
    if acknowledgement_id is not None:
        command = json.loads(row["acknowledgement"]) if row["acknowledgement"] else None
        if (
            command is None or acknowledgement_id != command["acknowledgementId"]
            or report["acknowledgedBy"] != command["owner"]
            or observation_age(report["acknowledgedUtc"], parse_utc(command["requestedUtc"])) > READINESS_CLOCK_SKEW
            or report["acknowledgedUtc"] > command["expiresUtc"]
        ):
            return None
    elif not observation or not matches_alert_session(report, observation):
        # A local receipt for an already-known alert still describes the original Guest.
        if report["phase"] != "acknowledged":
            return None
    db.execute("UPDATE device_alerts SET report = ? WHERE device_id = ? AND alert_id = ?",
               (json.dumps(report), device_id, alert_id))
    return report


def record_campaign(db, device_id, client, result, readiness, active, now):
    now_utc = iso_utc(now)
    db.execute(
        """INSERT INTO device_campaign (device_id, report_observation, report_seen) VALUES (?, ?, ?)
           ON CONFLICT (device_id) DO UPDATE SET report_observation = excluded.report_observation,
               report_seen = excluded.report_seen""",
        (device_id, json.dumps(result) if result else None, now_utc),
    )
    support = client.get("support") if client else None
    if support:
        scoped = {**support, "revision": result["revision"] if result is not None else None}
        db.execute(
            """INSERT INTO device_support (device_id, snapshot, received_utc) VALUES (?, ?, ?)
               ON CONFLICT (device_id) DO UPDATE SET snapshot = excluded.snapshot, received_utc = excluded.received_utc""",
            (device_id, json.dumps(scoped), now_utc),
        )
    else:
        db.execute("DELETE FROM device_support WHERE device_id = ?", (device_id,))
    if client is None:
        return None
    install = client["installation"]
    if install and observation_age(install["completedUtc"], now) < -READINESS_CLOCK_SKEW:
        install = None
    db.execute(
        "UPDATE device_campaign SET installation = ?, installation_seen = ? WHERE device_id = ?",
        (json.dumps(install) if install else None, now_utc, device_id),
    )
    previous = read_campaign_guest(db, device_id)
    observation = None
    if active["mode"] == "exam" and readiness is not None and readiness["revision"] == active["revision"]:
        row = read_readiness(db, device_id)
        accepted = json.loads(row["observation"]) if row else None
        if (
            accepted and same_fields(accepted, readiness, (*SESSION_FIELDS, "observedUtc"))
            and fresh_observation(accepted, now) and (previous is None or (
                readiness["revision"], readiness["bootUtc"], readiness["observedUtc"]
            ) > (previous["revision"], previous["bootUtc"], previous["observedUtc"]))
        ):
            same_boot = previous and same_fields(previous, accepted, ("revision", "bootUtc"))
            state = client["guestState"] or "unknown"
            last_session = accepted["guestSessionId"] if state == "present" else (
                previous["lastGuestSessionId"] if same_boot else None
            )
            same_guest = same_boot and accepted["guestSessionId"] in (None, previous["lastGuestSessionId"])
            student = previous.get("confirmedStudent") if same_guest else None
            previous_cert = previous.get("ltiCertId") if previous else None
            cert_id = previous_cert if same_guest else None
            last_exit = previous.get("lastGuestExit") if previous and previous.get("examId") == active["examId"] else None
            observation = {
                **{key: accepted[key] for key in (*SESSION_FIELDS, "observedUtc", "receivedUtc")},
                "examId": active["examId"], "state": state, "alertId": None, "lastGuestSessionId": last_session,
                "confirmedStudent": student, "lastGuestExit": last_exit, "ltiCertId": cert_id,
            }
            if previous_cert and (not same_guest or state == "absent"):
                db.execute("UPDATE lti_guest_bindings SET closed = 1 WHERE cert_id = ? AND closed = 0", (previous_cert,))
            if last_session and state == "absent" and not ended_guest_matches(observation, last_exit):
                binding = get_lti_binding(db, observation)
                name = (binding["student"] if binding["state"] == "verified" else None) if binding else student
                if name:
                    observation["lastGuestExit"] = {
                        "revision": observation["revision"], "bootUtc": observation["bootUtc"],
                        "guestSessionId": last_session, "exitedUtc": observation["observedUtc"], "student": name,
                        "source": "lti" if binding else "manual",
                    }
            if observation["state"] in ("present", "absent"):
                for row in db.execute(
                    "SELECT alert_id, report FROM device_alerts WHERE device_id = ? AND acknowledgement IS NOT NULL AND cancelled = 0",
                    (device_id,),
                ).fetchall():
                    if not matches_alert_session(json.loads(row["report"]), observation):
                        db.execute("UPDATE device_alerts SET cancelled = 1 WHERE device_id = ? AND alert_id = ?",
                                   (device_id, row["alert_id"]))
            if previous and not same_guest:
                db.execute("UPDATE exam_places SET submission = NULL WHERE device_id = ? AND exam_id = ?",
                           (device_id, active["examId"]))

    alert = None
    alert_report = client["alert"]
    if alert_report is not None and all(
        timestamp is None or observation_age(timestamp, now) >= -READINESS_CLOCK_SKEW
        for timestamp in (alert_report["receivedUtc"], alert_report["shownUtc"], alert_report["acknowledgedUtc"])
    ):
        alert = record_alert(db, device_id, alert_report, observation)
    if observation is None:
        return None
    if alert and matches_alert_session(alert, observation):
        observation["alertId"] = alert["alertId"]
    db.execute("UPDATE device_campaign SET guest_observation = ? WHERE device_id = ?", (json.dumps(observation), device_id))
    if not alert or observation["alertId"] is None or alert["phase"] == "acknowledged":
        return None
    row = db.execute("SELECT acknowledgement, cancelled FROM device_alerts WHERE device_id = ? AND alert_id = ?",
                     (device_id, alert["alertId"])).fetchone()
    if not row["acknowledgement"] or row["cancelled"] or not accepted["machineReady"]:
        return None
    command = json.loads(row["acknowledgement"])
    if command["expiresUtc"] <= now_utc:
        return None
    return {key: value for key, value in command.items() if key != "requestedUtc"}


def poll(db, device_id, token, result, readiness=None, client=None):
    db.execute("BEGIN IMMEDIATE")
    device = authenticated_device(db, device_id, token)
    now = utc_now()
    active = current_assignment(db, device_id)
    if readiness is not None and readiness["observedUtc"] <= iso_utc(now):
        db.execute("""INSERT INTO device_boots VALUES (?, ?, ?, ?)
            ON CONFLICT(device_id) DO UPDATE SET boot_utc=excluded.boot_utc,
                observed_utc=excluded.observed_utc, received_utc=excluded.received_utc
            WHERE (excluded.boot_utc, excluded.observed_utc) > (device_boots.boot_utc, device_boots.observed_utc)""",
            (device_id, readiness["bootUtc"], readiness["observedUtc"], iso_utc(now)))
    # Подтверждение новой загрузки закрывает и неполученное старое назначение.
    if readiness is not None and readiness["observedUtc"] <= iso_utc(now) and active["mode"] == "exam":
        bound = assignment_boot(db, device_id, active["revision"])
        current_boot = db.execute("SELECT boot_utc FROM device_boots WHERE device_id = ?", (device_id,)).fetchone()
        if current_boot and bound != current_boot["boot_utc"]:
            db.execute("UPDATE lti_guest_bindings SET closed = 1 WHERE device_id = ? AND closed = 0", (device_id,))
            active = assign_locked(db, device_id, None)
    latest_report = device["latest_report"]
    last_applied = device["last_applied"]
    if result is not None:
        assigned = db.execute(
            "SELECT revision, exam_id FROM assignments WHERE device_id = ? AND revision = ?",
            (device_id, result["revision"]),
        ).fetchone()
        if assigned is None or assignment(assigned) != {key: result[key] for key in ASSIGNMENT_FIELDS}:
            raise RequestError("unknown-assignment")
        report = json.dumps({**result, "receivedUtc": iso_utc(now)})
        if newer_report(latest_report, result, now):
            latest_report = report
        if result["outcome"] == "applied" and newer_report(last_applied, result, now):
            last_applied = report
        if result["revision"] == active["revision"] and result["outcome"] == "overridden":
            db.execute(
                "UPDATE lti_guest_bindings SET closed = 1 WHERE device_id = ? AND revision = ? AND closed = 0",
                (device_id, result["revision"]),
            )
    db.execute(
        "UPDATE devices SET last_seen = ?, latest_report = ?, last_applied = ? WHERE device_id = ?",
        (iso_utc(now), latest_report, last_applied, device_id),
    )
    record_readiness(db, device_id, active, json.loads(latest_report) if latest_report else None, result, readiness, now)
    command = record_campaign(db, device_id, client, result, readiness, active, now)
    auto_assign_ready_places(db, now, device_id=device_id)
    active = current_assignment(db, device_id)
    response = {"deviceId": device_id, **active}
    if command:
        response["alertAcknowledgement"] = command
    return response


def readiness_status(row, active, latest_report, now, stale_after):
    observation = json.loads(row["observation"]) if row else None
    current = observation if observation and observation["revision"] == active["revision"] else None
    machine_ready = bool(
        current and current["machineReady"] and observation_matches_report(current, latest_report, active)
        and fresh_observation(current, now, min(stale_after, READINESS_TIMEOUT))
    )
    return {
        "machineReady": machine_ready,
        "guestReady": machine_ready and bool(row["guest_confirmed"]),
        "bootUtc": current["bootUtc"] if current else None,
        "guestSessionId": current["guestSessionId"] if current else None,
        "lastObservationUtc": current["receivedUtc"] if current else None,
        "lastMachineConfirmation": json.loads(row["last_machine_confirmation"]) if row and row["last_machine_confirmation"] else None,
        "lastGuestConfirmation": json.loads(row["last_guest_confirmation"]) if row and row["last_guest_confirmation"] else None,
    }


def device_status(db, device, now, stale_after):
    device_id = device["device_id"]
    last_seen = device["last_seen"]
    age = elapsed_seconds(last_seen, now) if last_seen else None
    active = current_assignment(db, device_id)
    latest_report = json.loads(device["latest_report"]) if device["latest_report"] else None
    return {
        "deviceId": device_id,
        "assignment": active,
        "latestReport": latest_report,
        "lastApplied": json.loads(device["last_applied"]) if device["last_applied"] else None,
        "lastSeenUtc": last_seen,
        "connection": "never" if age is None else ("fresh" if age < stale_after else "stale"),
        "connectionAgeSeconds": age,
        "readiness": readiness_status(read_readiness(db, device_id), active, latest_report, now, stale_after),
    }


def status(db, device_id, stale_after):
    db.execute("BEGIN")
    device = device_row(db, device_id)
    if device is None:
        raise ValueError("Устройство не зарегистрировано")
    return device_status(db, device, utc_now(), stale_after)


def readiness_snapshots(db, now):
    db.execute("BEGIN")
    return [
        device_status(db, device, now, READINESS_TIMEOUT)
        for device in db.execute("SELECT * FROM devices ORDER BY device_id")
    ]


def readiness_table(db):
    rows = [(
        "ПК", "Назначение", "Ревизия", "Связь", "Можно входить", "Можно начинать", "Загрузка UTC", "Guest",
        "Машинная сверка UTC", "Проверка Guest UTC",
    )]
    connection = {"never": "не было", "fresh": "есть", "stale": "устарела"}
    for snapshot in readiness_snapshots(db, utc_now()):
        readiness = snapshot["readiness"]
        machine = readiness["lastMachineConfirmation"]
        guest = readiness["lastGuestConfirmation"]
        active = snapshot["assignment"]
        rows.append((
            snapshot["deviceId"], active["examId"] or active["mode"], str(active["revision"]), connection[snapshot["connection"]],
            "да" if readiness["machineReady"] else "нет", "да" if readiness["guestReady"] else "нет",
            readiness["bootUtc"] or "—", readiness["guestSessionId"] or "—",
            machine["receivedUtc"] if machine else "—", guest["confirmedUtc"] if guest else "—",
        ))
    widths = [max(map(len, column)) for column in zip(*rows)]
    return "\n".join("  ".join(value.ljust(width) for value, width in zip(row, widths)).rstrip() for row in rows)


def readiness_html(snapshots, now):
    headings = (
        "ПК", "Назначение", "Ревизия", "Связь", "Можно входить", "Можно начинать",
        "Последний опрос UTC", "Последняя машинная сверка UTC", "Последняя проверка Guest UTC",
    )
    headers = "".join(f'<th scope="col">{escape(label)}</th>' for label in headings)
    connection = {"never": "Опросов ещё не было", "fresh": "Есть", "stale": "Нет связи"}
    rows = []
    for snapshot in snapshots:
        active = snapshot["assignment"]
        readiness = snapshot["readiness"]
        machine = readiness["lastMachineConfirmation"]
        guest = readiness["lastGuestConfirmation"]
        values = (
            active["examId"] or "Обычный режим", str(active["revision"]), connection[snapshot["connection"]],
            "Да" if readiness["machineReady"] else "Нет", "Да" if readiness["guestReady"] else "Нет",
            snapshot["lastSeenUtc"] or "—", machine["receivedUtc"] if machine else "—", guest["confirmedUtc"] if guest else "—",
        )
        cells = "".join(f"<td>{escape(value)}</td>" for value in values)
        rows.append(f'<tr><th scope="row">{escape(snapshot["deviceId"])}</th>{cells}</tr>')
    table = "".join(rows) or f'<tr><td colspan="{len(headings)}">Нет зарегистрированных ПК</td></tr>'
    return f"""<!doctype html>
<html lang="ru">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="5">
<title>Готовность экзаменационных ПК</title>
<style>
  body {{ font: 1rem/1.5 system-ui, sans-serif; margin: 2rem; }}
  .table {{ overflow-x: auto; }}
  table {{ border-collapse: collapse; width: 100%; }}
  td, th {{ border-bottom: 1px solid #a0a8b2; padding: .55rem; text-align: left; }}
  tbody th {{ overflow-wrap: anywhere; }}
</style>
<main>
  <h1>Готовность экзаменационных ПК</h1>
  <p>Сводка на <time>{escape(iso_utc(now))}</time></p>
  <div class="table" role="region" aria-label="Статусы рабочих мест" tabindex="0">
    <table><thead><tr>{headers}</tr></thead><tbody>{table}</tbody></table>
  </div>
</main>
</html>"""


def confirm_guest(db, device_id, revision, boot_utc, guest_session_id):
    db.execute("BEGIN IMMEDIATE")
    return confirm_guest_locked(db, device_id, revision, boot_utc, guest_session_id)


def confirm_guest_locked(db, device_id, revision, boot_utc, guest_session_id):
    device = device_row(db, device_id)
    if device is None:
        raise ValueError("Устройство не зарегистрировано")
    now = utc_now()
    snapshot = device_status(db, device, now, READINESS_TIMEOUT)
    readiness = snapshot["readiness"]
    if (
        guest_session_id is None or not readiness["machineReady"] or snapshot["assignment"]["revision"] != revision
        or readiness["bootUtc"] != boot_utc or readiness["guestSessionId"] != guest_session_id
    ):
        raise ValueError("Сверьте готовность машины, ревизию и текущий сеанс Guest")
    confirmation = {"revision": revision, "bootUtc": boot_utc, "guestSessionId": guest_session_id, "confirmedUtc": iso_utc(now)}
    db.execute(
        "UPDATE device_readiness SET last_guest_confirmation = ?, guest_confirmed = 1 WHERE device_id = ?",
        (json.dumps(confirmation), device_id),
    )
    return confirmation


def get_place(db, device_id, exam_id):
    return db.execute("SELECT * FROM exam_places WHERE exam_id = ? AND device_id = ?", (exam_id, device_id)).fetchone()


def read_campaign_guest(db, device_id):
    row = db.execute("SELECT guest_observation FROM device_campaign WHERE device_id = ?", (device_id,)).fetchone()
    return json.loads(row["guest_observation"]) if row and row["guest_observation"] else None


def campaign_observation(db, device_id, saved, active, now):
    readiness_row = read_readiness(db, device_id)
    latest = json.loads(readiness_row["observation"]) if readiness_row else None
    if (
        saved and latest and active["mode"] == "exam" and saved["revision"] == active["revision"]
        and same_fields(saved, latest, (*SESSION_FIELDS, "observedUtc")) and fresh_observation(saved, now)
    ):
        return saved
    return None


def ended_guest_matches(observation, target):
    return bool(
        target and observation and observation["state"] == "absent"
        and same_fields(target, observation, ("revision", "bootUtc"))
        and target["guestSessionId"] == observation["lastGuestSessionId"]
    )


def get_lti_binding(db, observation):
    cert_id = observation.get("ltiCertId") if observation else None
    if cert_id:
        return db.execute("SELECT * FROM lti_guest_bindings WHERE cert_id = ?", (cert_id,)).fetchone()
    return None


def verified_lti(binding):
    return binding is not None and binding["state"] == "verified"


def submission_for_place(place, binding):
    receipt = binding["submission"] if verified_lti(binding) else (
        place["submission"] if place and binding is None else None
    )
    return json.loads(receipt) if receipt else None


def can_submit_after_exit(place, observation, binding):
    last_exit = observation.get("lastGuestExit") if observation else None
    if not ended_guest_matches(observation, last_exit):
        return False
    if binding is not None:
        return verified_lti(binding) and binding["closed"] and last_exit["source"] == "lti"
    return bool(
        place and last_exit["source"] == "manual"
        and observation.get("confirmedStudent") == last_exit["student"] == place["student"]
    )


def is_local_cleanup(report):
    return report and report["outcome"] == "overridden" and report["reason"] == "local-normal-source-confirmed"


def installation_status(db, device_id, expected_version, now):
    row = db.execute("SELECT installation, installation_seen FROM device_campaign WHERE device_id = ?", (device_id,)).fetchone()
    if row and row["installation"] and elapsed_seconds(row["installation_seen"], now) < READINESS_TIMEOUT:
        report = json.loads(row["installation"])
        return {"status": "installed" if report["version"] == expected_version else "other-release", **report}
    return {"status": "unconfirmed"}


def display_alert(row, observation, now):
    report = json.loads(row["report"])
    command = json.loads(row["acknowledgement"]) if row["acknowledgement"] else None
    current = bool(observation and observation["alertId"] == report["alertId"] and matches_alert_session(report, observation))
    status = report["phase"]
    if status != "acknowledged" and command:
        status = "session-ended" if row["cancelled"] else (
            "expired" if command["expiresUtc"] <= iso_utc(now) else "requested"
        )
    return {**report, "current": current, "status": status, "acknowledgement": command,
            "requestedByUid": row["acknowledged_uid"]}


def confirmed_report(db, device_id, active, report, now):
    if not report or report["revision"] != active["revision"]:
        return None
    seen = db.execute("SELECT report_observation, report_seen FROM device_campaign WHERE device_id = ?",
                      (device_id,)).fetchone()
    if not seen:
        return report if fresh_observation(report, now) else None
    if (
        seen["report_observation"] and elapsed_seconds(seen["report_seen"], now) < READINESS_TIMEOUT
        and same_fields(report, json.loads(seen["report_observation"]), RESULT_FIELDS)
    ):
        return report
    return None


def support_snapshot(db, device_id, now):
    row = db.execute("SELECT snapshot, received_utc FROM device_support WHERE device_id = ?", (device_id,)).fetchone()
    if not row:
        return None
    return {**json.loads(row["snapshot"]), "receivedUtc": row["received_utc"],
            "fresh": elapsed_seconds(row["received_utc"], now) < READINESS_TIMEOUT}


def device_display_fields(support):
    support = support or {}
    computer, admin = support.get("computerName"), support.get("adminName")
    return {"displayName": admin or computer, "computerName": computer, "adminName": admin}


def can_recover_unstarted_exam(db, device_id, active, exam_id, support, now):
    if (active["examId"] != exam_id or not support or not support["fresh"]
            or support["revision"] != active["revision"] or support["console"] == "unknown"):
        return False
    device = device_row(db, device_id)
    report = confirmed_report(db, device_id, active, json.loads(device["latest_report"] or "null"), now)
    if not report or report["outcome"] not in ("blocked", "error"):
        return False
    readiness = read_readiness(db, device_id)
    last_ready = json.loads(readiness["last_machine_confirmation"]) if readiness and readiness["last_machine_confirmation"] else None
    if last_ready and last_ready["revision"] == active["revision"]:
        return False
    return db.execute(
        "SELECT 1 FROM lti_guest_bindings WHERE device_id = ? AND exam_id = ?", (device_id, exam_id),
    ).fetchone() is None


def teacher_snapshot(db, device, exam_id, version, now, details=False, *, automatic_lti=False):
    device_id = device["device_id"]
    snapshot = device_status(db, device, now, READINESS_TIMEOUT)
    active = snapshot["assignment"]
    place = None if automatic_lti else get_place(db, device_id, exam_id)
    intended_exam = active["examId"] == exam_id
    saved = read_campaign_guest(db, device_id)
    observation = campaign_observation(db, device_id, saved, active, now) if intended_exam else None
    last_exit = saved.get("lastGuestExit") if saved and saved.get("examId") == exam_id else None
    if automatic_lti and last_exit and last_exit["source"] != "lti":
        last_exit = None
    binding = get_lti_binding(db, saved) if saved and saved.get("examId") == exam_id else None
    alert_rows = db.execute(
        "SELECT * FROM device_alerts WHERE device_id = ? ORDER BY rowid DESC LIMIT ?", (device_id, 10 if details else 1),
    ).fetchall()
    if observation and observation["alertId"] and (
        not alert_rows or alert_rows[0]["alert_id"] != observation["alertId"]
    ):
        row = db.execute("SELECT * FROM device_alerts WHERE device_id = ? AND alert_id = ?",
                         (device_id, observation["alertId"])).fetchone()
        if row:
            alert_rows = [row] + [historical for historical in alert_rows if historical["alert_id"] != row["alert_id"]]
    alerts = [display_alert(row, observation, now) for row in alert_rows]
    report = confirmed_report(db, device_id, active, snapshot["latestReport"], now)
    submission = submission_for_place(place, binding)
    eligible_exit = can_submit_after_exit(place, observation, binding)
    session_student = None
    if observation and (observation["state"] == "present" or eligible_exit):
        if binding is None and not automatic_lti:
            session_student = observation.get("confirmedStudent")
        elif verified_lti(binding) and (
            eligible_exit or (not binding["closed"] and snapshot["readiness"]["machineReady"])
        ):
            session_student = binding["student"]
    normal_target = (
        {key: submission[key] for key in SESSION_FIELDS}
        if not is_local_cleanup(report) and ended_guest_matches(observation, submission) else None
    )
    report_status = "pending"
    if snapshot["connection"] != "fresh":
        report_status = "offline"
    elif report:
        report_status = report["outcome"]
    guest_ready = bool(
        intended_exam and (place if binding is None else verified_lti(binding) and not binding["closed"])
        and observation and observation["state"] == "present"
        and snapshot["readiness"]["guestReady"]
    )
    current_boot = db.execute("SELECT boot_utc FROM device_boots WHERE device_id = ?", (device_id,)).fetchone()
    current_submission = bool(submission and (not current_boot or submission.get("bootUtc") == current_boot["boot_utc"]))
    summary = {
        "deviceId": device_id, "student": place["student"] if place else None, "sessionStudent": session_student,
        "sessionStudentSource": ("lti" if binding else "manual") if session_student else None,
        "sessionIdentityStatus": binding["state"] if binding and observation and observation["state"] == "present" else None,
        "installation": installation_status(db, device_id, version, now), "connection": snapshot["connection"],
        "connectionAgeSeconds": snapshot["connectionAgeSeconds"],
        "examId": active["examId"], "assignedMode": active["mode"], "reportStatus": report_status,
        "reportReason": report["reason"] if report else None,
        "machineReady": intended_exam and snapshot["readiness"]["machineReady"], "guestReady": guest_ready,
        "admissionsOpen": exam_window(db, exam_id, now)["state"] == "active" if automatic_lti or db.execute(
            "SELECT 1 FROM exam_windows WHERE exam_id = ?", (exam_id,)).fetchone() else True,
        "guestState": observation["state"] if observation else None, "submitted": current_submission,
        "submissionSource": ("lti" if binding else "manual") if submission else None,
        "lastGuestExit": last_exit, "canSubmitAfterExit": eligible_exit and submission is None,
        "normalTarget": normal_target, "canReturnToNormal": bool(intended_exam and (is_local_cleanup(report) or normal_target)),
        "alert": {key: alerts[0][key] for key in ("current", "status", "reason")} if alerts else None,
    }
    if details:
        if automatic_lti:
            snapshot["readiness"]["guestReady"] = guest_ready
        summary.update({
            "device": snapshot, "alerts": alerts, "submission": submission,
            "guestObservation": {key: observation[key] for key in (
                *SESSION_FIELDS, "observedUtc", "receivedUtc", "state", "alertId", "lastGuestSessionId",
            )} if observation else None,
        })
    return summary


def selected_guest(db, device, exam_id, target, now):
    device_id = device["device_id"]
    active = current_assignment(db, device_id)
    observation = campaign_observation(db, device_id, read_campaign_guest(db, device_id), active, now)
    if (
        active["examId"] != exam_id or not observation or observation["state"] != "present"
        or not same_fields(target, observation, SESSION_FIELDS)
    ):
        raise ValueError("Сеанс Guest изменился или связь устарела. Обновите список")
    return observation


def selected_lti_guest(db, device_id, exam_id, target, now):
    device = device_row(db, device_id)
    if device is None:
        raise ValueError("ПК не зарегистрирован")
    observation = selected_guest(db, device, exam_id, target, now)
    if not device_status(db, device, now, READINESS_TIMEOUT)["readiness"]["machineReady"]:
        raise ValueError("Машинная готовность для текущего Guest не подтверждена")
    return observation


def lti_binding_target(binding):
    return {
        "revision": binding["revision"], "bootUtc": binding["boot_utc"],
        "guestSessionId": binding["guest_session_id"],
    }


def bind_lti_certificate(db, cert_id, exam_id, device_id, target, now=None, minutes=15):
    if (
        not valid_code(LTI_CERT_ID, cert_id) or not valid_code(IDENTIFIER, device_id)
        or not valid_code(IDENTIFIER, exam_id) or exam_id.startswith(FILE_TRACE_EXAM_PREFIX)
        or not valid_session_target(target) or type(minutes) is not int or not 1 <= minutes <= 30
    ):
        raise ValueError("Недопустимый сертификат или привязка текущего сеанса")
    db.execute("BEGIN IMMEDIATE")
    now = now or utc_now()
    observation = selected_lti_guest(db, device_id, exam_id, target, now)
    registered = db.execute("SELECT * FROM lti_guest_bindings WHERE cert_id = ?", (cert_id,)).fetchone()
    if registered is not None:
        if (
            registered["exam_id"] == exam_id and registered["device_id"] == device_id
            and lti_binding_target(registered) == target and not registered["closed"]
            and registered["state"] in ("pending", "verified") and registered["expires_utc"] > iso_utc(now)
        ):
            return
        raise ValueError("Сертификат уже использован для привязки Guest")
    if db.execute("SELECT 1 FROM exam_windows WHERE exam_id = ?", (exam_id,)).fetchone():
        require_exam_window(db, exam_id, now)
    save_lti_certificate(db, cert_id, exam_id, device_id, target, observation, now + timedelta(minutes=minutes))


def save_lti_certificate(db, cert_id, exam_id, device_id, target, observation, expires):
    try:
        db.execute(
            """INSERT INTO lti_guest_bindings (cert_id, exam_id, device_id, revision, boot_utc, guest_session_id, expires_utc)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (cert_id, exam_id, device_id, *(target[key] for key in SESSION_FIELDS),
             iso_utc(expires)),
        )
    except sqlite3.IntegrityError:
        raise ValueError("У этого сеанса Guest уже есть привязка сертификата") from None
    observation["ltiCertId"] = cert_id
    if observation.pop("confirmedStudent", None) is not None:
        db.execute("UPDATE device_readiness SET guest_confirmed = 0 WHERE device_id = ?", (device_id,))
    db.execute("UPDATE device_campaign SET guest_observation = ? WHERE device_id = ?",
               (json.dumps(observation), device_id))


def parse_guest_certificate_request(body):
    try:
        value = json.loads(body.decode("utf-8"), object_pairs_hook=unique_keys)
    except (ValueError, RecursionError):
        raise RequestError("invalid-json") from None
    if (not isinstance(value, dict) or value.keys() != {"deviceId", "examId", "csr", *SESSION_FIELDS}
            or not valid_code(IDENTIFIER, value["deviceId"]) or not valid_code(IDENTIFIER, value["examId"])
            or not isinstance(value["csr"], str) or not value["csr"].isascii()):
        raise RequestError("invalid-guest-certificate-request")
    target = {key: value[key] for key in SESSION_FIELDS}
    if not valid_session_target(target):
        raise RequestError("invalid-guest-certificate-request")
    return value["deviceId"], value["examId"], target, value["csr"].encode("ascii")


def parse_recovery_key_request(body):
    try:
        value = json.loads(body.decode("utf-8"), object_pairs_hook=unique_keys)
    except (ValueError, RecursionError):
        raise RequestError("invalid-recovery-key-request") from None
    if (not isinstance(value, dict) or value.keys() != {"deviceId", "keyId", "encrypted"}
            or not valid_code(IDENTIFIER, value["deviceId"])
            or not valid_code(RECOVERY_KEY_ID, value["keyId"])
            or not isinstance(value["encrypted"], str)):
        raise RequestError("invalid-recovery-key-request")
    try:
        ciphertext = base64.b64decode(value["encrypted"], validate=True)
    except ValueError:
        raise RequestError("invalid-recovery-ciphertext") from None
    if (len(ciphertext) != RECOVERY_CIPHERTEXT_BYTES
            or base64.b64encode(ciphertext).decode("ascii") != value["encrypted"]):
        raise RequestError("invalid-recovery-ciphertext")
    return value["deviceId"], value["keyId"], ciphertext


def save_recovery_key(db, expected_key_id, token, body):
    device_id, key_id, ciphertext = parse_recovery_key_request(body)
    db.execute("BEGIN IMMEDIATE")
    authenticated_device(db, device_id, token)
    if key_id != expected_key_id:
        return HTTPStatus.FORBIDDEN, "recovery-key-id-mismatch"
    existing = db.execute(
        "SELECT key_id, ciphertext FROM device_recovery_keys WHERE device_id = ?", (device_id,),
    ).fetchone()
    if existing is None:
        db.execute("INSERT INTO device_recovery_keys VALUES (?, ?, ?)", (device_id, key_id, ciphertext))
    elif (existing["key_id"], existing["ciphertext"]) != (key_id, ciphertext):
        return HTTPStatus.CONFLICT, "recovery-key-already-stored"
    return HTTPStatus.NO_CONTENT, None


def issue_guest_certificate(db, issuer, exams, token, body):
    device_id, exam_id, target, csr = parse_guest_certificate_request(body)
    db.execute("BEGIN IMMEDIATE")
    authenticated_device(db, device_id, token)
    if exam_id not in exams:
        raise PermissionError("certificate-issuance-not-enabled")
    now = utc_now()
    observation = selected_lti_guest(db, device_id, exam_id, target, now)
    digest = hashlib.sha256(csr).digest()
    existing = db.execute("""SELECT binding.cert_id, binding.closed, binding.state, binding.expires_utc,
                                    issued.csr_digest, issued.leaf_der, issued.issuer_der
                              FROM lti_guest_bindings binding
                              LEFT JOIN lti_issued_certificates issued ON issued.cert_id = binding.cert_id
                              WHERE binding.exam_id = ? AND binding.device_id = ? AND binding.revision = ?
                                AND binding.boot_utc = ? AND binding.guest_session_id = ?""",
                          (exam_id, device_id, *(target[key] for key in SESSION_FIELDS))).fetchone()
    if existing is not None:
        if (existing["closed"] or existing["state"] not in ("pending", "verified")
                or (existing["expires_utc"] <= iso_utc(now) and existing["state"] != "verified") or existing["csr_digest"] != digest
                or existing["issuer_der"] != issuer.issuer_der or observation.get("ltiCertId") != existing["cert_id"]):
            raise ValueError("Сертификат не соответствует текущему сеансу Guest")
        if existing["state"] != "verified":
            require_exam_window(db, exam_id, now)
        leaf, issuer_der = existing["leaf_der"], existing["issuer_der"]
        if existing["expires_utc"] <= iso_utc(now + timedelta(minutes=3)):
            if existing["state"] != "verified":
                require_exam_window(db, exam_id, now)
            cert_id, leaf, expires = issuer.issue(csr, now)
            db.execute("INSERT INTO lti_certificate_aliases VALUES (?, ?, ?)",
                       (existing["cert_id"], cert_id, existing["expires_utc"]))
            db.execute("UPDATE lti_certificate_aliases SET canonical_cert_id = ? WHERE canonical_cert_id = ?",
                       (cert_id, existing["cert_id"]))
            db.execute("DELETE FROM lti_issued_certificates WHERE cert_id = ?", (existing["cert_id"],))
            db.execute("UPDATE lti_guest_bindings SET cert_id = ?, expires_utc = ? WHERE cert_id = ?",
                       (cert_id, iso_utc(expires), existing["cert_id"]))
            db.execute("INSERT INTO lti_issued_certificates VALUES (?, ?, ?, ?)",
                       (cert_id, digest, leaf, issuer_der))
            observation["ltiCertId"] = cert_id
            db.execute("UPDATE device_campaign SET guest_observation = ? WHERE device_id = ?",
                       (json.dumps(observation), device_id))
    else:
        require_exam_window(db, exam_id, now)
        cert_id, leaf, expires = issuer.issue(csr, now)
        observation = selected_lti_guest(db, device_id, exam_id, target, utc_now())
        save_lti_certificate(db, cert_id, exam_id, device_id, target, observation, expires)
        issuer_der = issuer.issuer_der
        db.execute("INSERT INTO lti_issued_certificates VALUES (?, ?, ?, ?)", (cert_id, digest, leaf, issuer_der))
    return {"leaf": base64.b64encode(leaf).decode("ascii"), "issuer": base64.b64encode(issuer_der).decode("ascii")}


def revoke_lti_certificate(db, cert_id):
    if not valid_code(LTI_CERT_ID, cert_id):
        raise ValueError("Недопустимый идентификатор сертификата")
    db.execute("BEGIN IMMEDIATE")
    result = db.execute("UPDATE lti_guest_bindings SET state = 'revoked', submission = NULL WHERE cert_id = ?", (cert_id,))
    if result.rowcount != 1:
        raise ValueError("Сертификат не зарегистрирован")


def valid_lti_payload(payload):
    return (
        isinstance(payload, dict) and payload.keys() == {"examId", "certId", "uid", "student"}
        and valid_code(IDENTIFIER, payload["examId"]) and valid_code(LTI_CERT_ID, payload["certId"])
        and valid_code(LTI_UID, payload["uid"]) and valid_text(payload["student"], 256)
    )


def record_lti_binding(db, payload, now=None, *, automatic_issuance_exams=()):
    if not valid_lti_payload(payload):
        raise RequestError("invalid-lti-binding")
    cert_id, exam_id, uid = payload["certId"], payload["examId"], payload["uid"]
    db.execute("BEGIN IMMEDIATE")
    now = now or utc_now()
    alias = db.execute("SELECT canonical_cert_id FROM lti_certificate_aliases WHERE cert_id = ? AND expires_utc > ?",
                       (cert_id, iso_utc(now))).fetchone()
    if alias:
        cert_id = alias["canonical_cert_id"]
    binding = db.execute("SELECT * FROM lti_guest_bindings WHERE cert_id = ?", (cert_id,)).fetchone()
    if (
        binding is None or binding["exam_id"] != exam_id or binding["closed"]
        or binding["state"] not in ("pending", "verified") or binding["expires_utc"] <= iso_utc(now)
    ):
        return HTTPStatus.CONFLICT
    if exam_id in automatic_issuance_exams and not db.execute(
        "SELECT 1 FROM lti_issued_certificates WHERE cert_id = ?", (cert_id,),
    ).fetchone():
        return HTTPStatus.CONFLICT
    device_id = binding["device_id"]
    try:
        observation = selected_lti_guest(db, device_id, exam_id, lti_binding_target(binding), now)
    except ValueError:
        return HTTPStatus.CONFLICT
    if observation.get("ltiCertId") != cert_id:
        return HTTPStatus.CONFLICT
    if exam_id in automatic_issuance_exams or db.execute("SELECT 1 FROM exam_windows WHERE exam_id = ?", (exam_id,)).fetchone():
        if exam_window(db, exam_id, now)["state"] != "active":
            return HTTPStatus.CONFLICT
    if binding["uid"] == uid:
        return HTTPStatus.NO_CONTENT
    other_bindings = db.execute(
        """SELECT * FROM lti_guest_bindings
           WHERE exam_id = ? AND uid = ? AND cert_id != ? AND closed = 0 AND state IN ('verified', 'conflict')""",
        (exam_id, uid, cert_id),
    ).fetchall()
    conflicts = []
    unresolved = False
    for other in other_bindings:
        other_device_id = other["device_id"]
        if current_assignment(db, other_device_id)["revision"] != other["revision"]:
            continue
        try:
            selected = selected_lti_guest(db, other_device_id, exam_id, lti_binding_target(other), now)
        except ValueError:
            unresolved = True
        else:
            if selected.get("ltiCertId") == other["cert_id"]:
                conflicts.append(other["cert_id"])
            else:
                unresolved = True
    if binding["uid"] is not None or conflicts:
        db.execute("UPDATE lti_guest_bindings SET uid = COALESCE(uid, ?) WHERE cert_id = ?", (uid, cert_id))
        db.executemany("UPDATE lti_guest_bindings SET state = 'conflict', submission = NULL WHERE cert_id = ?",
                       ((affected,) for affected in (cert_id, *conflicts)))
        return HTTPStatus.CONFLICT
    if unresolved:
        return HTTPStatus.CONFLICT
    db.execute("UPDATE lti_guest_bindings SET uid = ?, student = ?, state = 'verified' WHERE cert_id = ?",
               (uid, payload["student"], cert_id))
    # Сверка готовности, сделанная до привязки LTI, относилась к ручной записи.
    db.execute("UPDATE device_readiness SET guest_confirmed = 0 WHERE device_id = ?", (device_id,))
    return HTTPStatus.NO_CONTENT


def request_acknowledgement(db, device, exam_id, target, uid, now):
    device_id = device["device_id"]
    observation = selected_guest(db, device, exam_id, target, now)
    snapshot = device_status(db, device, now, READINESS_TIMEOUT)
    if not snapshot["readiness"]["machineReady"] or observation["alertId"] != target["alertId"]:
        raise ValueError("Эта тревога больше не актуальна")
    row = db.execute("SELECT * FROM device_alerts WHERE device_id = ? AND alert_id = ?",
                     (device_id, target["alertId"])).fetchone()
    if row is None:
        raise ValueError("Тревога не найдена")
    report = json.loads(row["report"])
    if not same_fields(report, target, ALERT_TARGET_FIELDS) or row["acknowledgement"] or report["phase"] == "acknowledged":
        raise ValueError("Для этой тревоги снятие уже запрошено или подтверждено")
    owner = pwd.getpwuid(uid).pw_name
    if not valid_code(IDENTIFIER, owner):
        raise ValueError("Недопустимое имя учётной записи владельца")
    command = {
        **target, "owner": owner, "acknowledgementId": str(uuid4()), "requestedUtc": iso_utc(now),
        "expiresUtc": iso_utc(now + timedelta(seconds=ALERT_ACK_TIMEOUT)),
    }
    db.execute("UPDATE device_alerts SET acknowledgement = ?, acknowledged_uid = ? WHERE device_id = ? AND alert_id = ?",
               (json.dumps(command), uid, device_id, target["alertId"]))
    return command


def reset_place_confirmation(db, device_id, exam_id):
    if current_assignment(db, device_id)["examId"] == exam_id:
        observation = read_campaign_guest(db, device_id)
        binding = get_lti_binding(db, observation) if observation and observation.get("examId") == exam_id else None
        if not verified_lti(binding):
            db.execute("UPDATE device_readiness SET guest_confirmed = 0 WHERE device_id = ?", (device_id,))
        if observation and observation.pop("confirmedStudent", None) is not None:
            db.execute("UPDATE device_campaign SET guest_observation = ? WHERE device_id = ?",
                       (json.dumps(observation), device_id))


def exam_window(db, exam_id, now):
    row = db.execute("SELECT * FROM exam_windows WHERE exam_id = ?", (exam_id,)).fetchone()
    if row is None:
        return {"state": "not-started", "startedUtc": None, "endsUtc": None, "endedUtc": None, "remainingSeconds": 0}
    seconds = (parse_utc(row["ends_utc"]) - now).total_seconds()
    remaining = max(0, math.ceil(seconds))
    return {"state": "ended" if row["ended_utc"] or seconds <= 0 else "active",
            "startedUtc": row["started_utc"], "endsUtc": row["ends_utc"], "endedUtc": row["ended_utc"],
            "remainingSeconds": 0 if row["ended_utc"] else remaining}


def require_exam_window(db, exam_id, now):
    if exam_window(db, exam_id, now)["state"] != "active":
        raise ValueError("Приём новых участников закрыт: экзамен не начат или завершён")


def ready_for_assignment(db, device_id, version, now):
    device = device_row(db, device_id)
    active = current_assignment(db, device_id)
    report = confirmed_report(db, device_id, active,
                              json.loads(device["latest_report"]) if device["latest_report"] else None, now)
    normal = report and ((active["mode"] == "normal" and report["outcome"] == "applied") or is_local_cleanup(report))
    boot = db.execute("SELECT * FROM device_boots WHERE device_id = ?", (device_id,)).fetchone()
    support = support_snapshot(db, device_id, now)
    installation = installation_status(db, device_id, version, now)
    roster = db.execute("SELECT reset_utc FROM teacher_roster WHERE id = 1").fetchone()
    visible = not roster or roster["reset_utc"] is None or installation.get("completedUtc", "") > roster["reset_utc"]
    return bool(visible and normal and boot and elapsed_seconds(boot["received_utc"], now) < READINESS_TIMEOUT
                and report["observedUtc"] >= boot["boot_utc"]
                and fresh_observation({"observedUtc":boot["observed_utc"]}, now)
                and support and support["fresh"] and support["revision"] == active["revision"]
                and support["console"] == "guest-absent" and support.get("usersSignedOut") is True
                and installation["status"] == "installed")


def auto_assign_ready_places(db, now, *, device_id=None):
    windows = [row for row in db.execute("SELECT exam_id, auto_version FROM exam_windows WHERE auto_version IS NOT NULL")
               if exam_window(db, row["exam_id"], now)["state"] == "active"]
    # Without a classroom/group selector, concurrent windows cannot choose a PC safely.
    if len(windows) != 1:
        return
    window = windows[0]
    devices = [device_id] if device_id is not None else [row["device_id"] for row in db.execute("SELECT device_id FROM devices")]
    for selected in devices:
        if current_assignment(db, selected)["mode"] != "normal":
            continue
        # Any prior assignment to this exam requires an explicit new teacher command.
        # In particular a reboot or local normal must never re-open the old exam.
        if db.execute("SELECT 1 FROM assignments WHERE device_id = ? AND exam_id = ?", (selected, window["exam_id"])).fetchone():
            continue
        if ready_for_assignment(db, selected, window["auto_version"], now):
            assign_locked(db, selected, window["exam_id"])


def group_assign(db, exam_id, mode, selection, targets, now, *, automatic_lti=False, version=None):
    devices = [row["device_id"] for row in db.execute("SELECT device_id FROM devices ORDER BY device_id")]
    if selection == "*":
        selection = [
            device_id for device_id in devices
            if (ready_for_assignment(db, device_id, version, now) if mode == "exam" else
                current_assignment(db, device_id)["examId"] == exam_id
                or (not automatic_lti and get_place(db, device_id, exam_id) is not None))
        ]
    results = []
    for device_id in selection:
        try:
            if device_id not in devices:
                raise ValueError("ПК не зарегистрирован")
            active = current_assignment(db, device_id)
            device = device_row(db, device_id)
            latest = json.loads(device["latest_report"]) if device["latest_report"] else None
            report = confirmed_report(db, device_id, active, latest, now)
            local_cleanup = is_local_cleanup(report)
            if active["mode"] == "exam" and active["examId"] != exam_id and not (mode == "exam" and local_cleanup):
                raise ValueError("Назначен другой экзамен")
            target = targets.get(device_id)
            if mode == "normal" and local_cleanup and target is not None:
                raise ValueError("ПК уже локально вышел из экзамена. Обновите список")
            if mode == "normal" and active["mode"] == "exam" and not local_cleanup:
                place = None if automatic_lti else get_place(db, device_id, exam_id)
                saved = read_campaign_guest(db, device_id)
                binding = get_lti_binding(db, saved)
                submission = submission_for_place(place, binding)
                if submission is None:
                    raise ValueError("Сдача не подтверждена")
                observation = campaign_observation(db, device_id, saved, active, now)
                if not ended_guest_matches(observation, submission):
                    raise ValueError("Выход Guest не подтверждён")
                if target is None:
                    raise ValueError("Выберите подтверждённый сеанс Guest в обновлённой панели")
                if not same_fields(target, submission, SESSION_FIELDS):
                    raise ValueError("Сеанс Guest изменился или связь устарела. Обновите список")
            force = mode == "exam" and bool(local_cleanup)
            if mode == "exam" and (active["examId"] != exam_id or force) and (
                automatic_lti or db.execute("SELECT 1 FROM exam_windows WHERE exam_id = ?", (exam_id,)).fetchone()
            ):
                require_exam_window(db, exam_id, now)
            if mode == "exam" and automatic_lti and (active["examId"] != exam_id or force) and not ready_for_assignment(db, device_id, version, now):
                raise ValueError("Нужны свежий подтверждённый normal, выход всех пользователей и готовая установка текущего выпуска")
            assigned = assign_locked(db, device_id, exam_id if mode == "exam" else None, force=force)
            results.append({"deviceId": device_id, "status": "pending" if assigned != active else "unchanged"})
        except ValueError as error:
            results.append({"deviceId": device_id, "status": "blocked", "reason": str(error)})
    return results


TEACHER_ACTIONS = {
    "start-exam": set(), "end-exam": set(),
    "list": set(), "details": {"deviceId"}, "bind": {"deviceId", "student"}, "move": {"deviceId", "destination"},
    "exam": {"devices"}, "normal": {"devices"}, "guest": {"deviceId", "target", "checks"},
    "submit": {"deviceId", "target"}, "dismiss": {"deviceId", "target"},
    "recover-normal": {"deviceId", "revision"},
}


def teacher_dispatch(db_path, owner_uid, expected_version, uid, request, *, automatic_lti_exams=()):
    if not isinstance(request, dict):
        raise ValueError("Недопустимая команда TUI")
    action = request.get("action")
    required = {"action", "examId", "version"}
    allowed_extra = {"targets"} if action == "normal" else set()
    if (
        not isinstance(action, str) or action not in TEACHER_ACTIONS
        or not (required | TEACHER_ACTIONS[action]) <= request.keys() <= (required | TEACHER_ACTIONS[action] | allowed_extra)
        or not valid_code(IDENTIFIER, request["examId"]) or request["version"] != expected_version
    ):
        raise ValueError("Недопустимая команда TUI")
    if action == "dismiss" and uid != owner_uid:
        raise PermissionError("Снятие тревоги доступно владельцу")
    if action == "recover-normal" and uid != owner_uid:
        raise PermissionError("Восстановление обычного режима доступно владельцу")
    exam_id, version = request["examId"], request["version"]
    if exam_id.startswith(FILE_TRACE_EXAM_PREFIX) and uid != owner_uid:
        raise PermissionError("Файловая диагностика доступна владельцу")
    automatic_lti = exam_id in automatic_lti_exams
    if automatic_lti and action in ("bind", "move"):
        raise ValueError("Для этого экзамена ФИО поступают из Moodle через LTI")
    read_only = action in ("list", "details")
    try:
        with closing(connect(db_path, read_only=read_only)) as db, db:
            db.execute("BEGIN" if read_only else "BEGIN IMMEDIATE")
            return teacher_command(db, uid, owner_uid, exam_id, version, action, request, utc_now(),
                                   automatic_lti=automatic_lti)
    except sqlite3.Error:
        raise ValueError("База контроллера недоступна") from None


def teacher_command(db, uid, owner_uid, exam_id, version, action, request, now, *, automatic_lti=False):
    if action in ("start-exam", "end-exam"):
        if action == "start-exam":
            db.execute("INSERT OR IGNORE INTO exam_windows (exam_id, started_utc, ends_utc, ended_utc, auto_version) VALUES (?, ?, ?, NULL, ?)",
                       (exam_id, iso_utc(now), iso_utc(now + timedelta(minutes=200)), version if automatic_lti else None))
            if automatic_lti:
                db.execute("UPDATE exam_windows SET auto_version = COALESCE(auto_version, ?) WHERE exam_id = ?", (version, exam_id))
                auto_assign_ready_places(db, now)
        else:
            if exam_window(db, exam_id, now)["state"] == "not-started":
                raise ValueError("Экзамен ещё не начат")
            db.execute("UPDATE exam_windows SET ended_utc = COALESCE(ended_utc, ?) WHERE exam_id = ?", (iso_utc(now), exam_id))
        return exam_window(db, exam_id, now)
    if action == "list":
        devices = db.execute("""SELECT d.*, s.snapshot AS support_label FROM devices d
            LEFT JOIN device_support s USING (device_id)
            LEFT JOIN device_campaign c USING (device_id)
            LEFT JOIN teacher_roster r ON r.id = 1
            WHERE r.reset_utc IS NULL OR json_extract(c.installation, '$.completedUtc') > r.reset_utc
            ORDER BY d.device_id""")
        return {"owner": uid == owner_uid, "examWindow": exam_window(db, exam_id, now), "places": [
            {**teacher_snapshot(db, device, exam_id, version, now, automatic_lti=automatic_lti),
             **device_display_fields(json.loads(device["support_label"] or "null"))} for device in devices
        ]}
    if action in ("exam", "normal"):
        selected = request["devices"]
        if selected != "*" and (
            not isinstance(selected, list) or not 1 <= len(selected) <= 100
            or any(not valid_code(IDENTIFIER, device_id) for device_id in selected) or len(set(selected)) != len(selected)
        ):
            raise ValueError("Укажите номера зарегистрированных ПК или * для всех мест выбранного экзамена")
        targets = request.get("targets", {})
        if (
            not isinstance(targets, dict) or len(targets) > 100
            or any(
                not valid_code(IDENTIFIER, device_id) or (selected != "*" and device_id not in selected)
                or not valid_session_target(target)
                for device_id, target in targets.items()
            )
        ):
            raise ValueError("Недопустимая привязка текущего сеанса")
        return group_assign(db, exam_id, action, selected, targets, now, automatic_lti=automatic_lti, version=version)
    device_id = request["deviceId"]
    device = device_row(db, device_id) if valid_code(IDENTIFIER, device_id) else None
    if device is None:
        raise ValueError("ПК не зарегистрирован")
    if action == "details":
        result = teacher_snapshot(db, device, exam_id, version, now, details=True, automatic_lti=automatic_lti)
        support = support_snapshot(db, device_id, now)
        result.update(device_display_fields(support))
        if uid == owner_uid:
            result["support"] = support
            result["canRecoverNormal"] = can_recover_unstarted_exam(db, device_id, result["device"]["assignment"], exam_id, support, now)
        return result
    if action == "recover-normal":
        active = current_assignment(db, device_id)
        support = support_snapshot(db, device_id, now)
        if (type(request["revision"]) is not int or request["revision"] != active["revision"]
                or not can_recover_unstarted_exam(db, device_id, active, exam_id, support, now)):
            raise ValueError("Восстановление доступно после свежего отчёта о сбое до начала экзамена")
        return assign_locked(db, device_id, None)
    place = None if automatic_lti else get_place(db, device_id, exam_id)
    if action == "bind":
        student = request["student"]
        if not valid_text(student, 100):
            raise ValueError("Укажите ФИО без управляющих символов")
        if not place or place["student"] != student:
            db.execute("""INSERT INTO exam_places (exam_id, device_id, student) VALUES (?, ?, ?)
                       ON CONFLICT (exam_id, device_id) DO UPDATE SET student = excluded.student, submission = NULL""",
                       (exam_id, device_id, student))
            reset_place_confirmation(db, device_id, exam_id)
        return {"student": student}
    if action == "move":
        destination = request["destination"]
        if not valid_code(IDENTIFIER, destination) or not device_row(db, destination) or not place:
            raise ValueError("Проверьте исходное и новое место")
        if get_place(db, destination, exam_id):
            raise ValueError("На новом месте уже есть студент")
        db.execute("UPDATE exam_places SET device_id = ?, submission = NULL WHERE device_id = ? AND exam_id = ?",
                   (destination, device_id, exam_id))
        for moved in (device_id, destination):
            reset_place_confirmation(db, moved, exam_id)
        return {"student": place["student"], "deviceId": destination}

    target = request["target"]
    if not valid_session_target(target, alert=action == "dismiss"):
        raise ValueError("Недопустимая привязка текущего сеанса")
    if action == "dismiss":
        return request_acknowledgement(db, device, exam_id, target, uid, now)
    active = current_assignment(db, device_id)
    saved = read_campaign_guest(db, device_id)
    observation = campaign_observation(db, device_id, saved, active, now)
    binding = get_lti_binding(db, observation) if active["examId"] == exam_id else None
    if binding is not None and not verified_lti(binding):
        raise ValueError("Личность LTI для текущего Guest не подтверждена")
    if binding is None and not place:
        if automatic_lti:
            raise ValueError("Ожидается подтверждённый вход этого Guest через Moodle")
        raise ValueError("Сначала укажите студента на этом месте")
    if action == "guest":
        observation = selected_guest(db, device, exam_id, target, now)
        if binding is not None and binding["closed"]:
            raise ValueError("Сеанс Guest уже завершён")
        if request["checks"] != ["file", "project", "wazuh"]:
            raise ValueError("Подтвердите файловый запрет, проект и Wazuh")
        confirmation = confirm_guest_locked(db, device_id, target["revision"], target["bootUtc"], target["guestSessionId"])
        if binding is None:
            observation["confirmedStudent"] = place["student"]
            db.execute("UPDATE device_campaign SET guest_observation = ? WHERE device_id = ?",
                       (json.dumps(observation), device_id))
        return confirmation
    after_exit = (
        active["examId"] == exam_id and can_submit_after_exit(place, observation, binding)
        and ended_guest_matches(observation, target)
    )
    if not after_exit:
        selected_guest(db, device, exam_id, target, now)
        snapshot = device_status(db, device, now, READINESS_TIMEOUT)
        if (binding is not None and binding["closed"]) or not snapshot["readiness"]["guestReady"]:
            raise ValueError("Сначала подтвердите место и текущий сеанс Guest")
    previous = submission_for_place(place, binding)
    if previous and same_fields(previous, target, SESSION_FIELDS):
        return previous
    receipt = {**target, "confirmedUtc": iso_utc(now), "confirmedByUid": uid}
    if binding is None:
        db.execute("UPDATE exam_places SET submission = ? WHERE device_id = ? AND exam_id = ?",
                   (json.dumps(receipt), device_id, exam_id))
    else:
        db.execute("UPDATE lti_guest_bindings SET submission = ? WHERE cert_id = ?", (json.dumps(receipt), binding["cert_id"]))
    return receipt


def valid_session_target(target, *, alert=False):
    fields = ALERT_TARGET_FIELDS if alert else SESSION_FIELDS
    return (
        isinstance(target, dict) and target.keys() == set(fields)
        and type(target["revision"]) is int and 1 <= target["revision"] <= MAX_REVISION
        and valid_utc(target["bootUtc"]) and valid_code(IDENTIFIER, target["guestSessionId"])
        and (not alert or valid_code(UUID, target["alertId"]))
    )


DIAGNOSTICS_PATH = "/install/diagnostics"
MAX_DIAGNOSTICS_BODY = 8 * 1024 * 1024
MAX_DIAGNOSTICS_STORAGE = 128 * 1024 * 1024
MAX_DIAGNOSTICS_REPORTS = 256
FILE_TRACE_PATH = "/exam/v1/file-trace"
FILE_TRACE_CHUNK = 1024 * 1024
FILE_TRACE_IDLE_SECONDS = 120
FILE_TRACE_TOTAL_SECONDS = 120 * 60
FILE_TRACE_DISK_RESERVE = 128 * 1024 * 1024
FILE_TRACE_DIGEST = re.compile(r"[0-9A-Fa-f]{64}")
FILE_TRACE_LENGTH = re.compile(r"[1-9][0-9]{0,19}")
FILE_TRACE_REVISION = re.compile(r"[1-9][0-9]{0,9}")


class FileTraceError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status


def file_trace_authorized(db, device_id, token, revision):
    authenticated_device(db, device_id, token)
    assigned = db.execute(
        "SELECT exam_id FROM assignments WHERE device_id = ? AND revision = ?", (device_id, revision),
    ).fetchone()
    exam_id = assigned["exam_id"] if assigned else None
    return exam_id is not None and exam_id.startswith(FILE_TRACE_EXAM_PREFIX)


def private_directory(metadata):
    return stat.S_ISDIR(metadata.st_mode) and stat.S_IMODE(metadata.st_mode) == 0o700 and metadata.st_uid == os.geteuid()


@contextmanager
def locked_private_directory(path):
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if not private_directory(os.fstat(directory)):
            raise ValueError("Каталог должен принадлежать контроллеру и иметь права 0700")
        fcntl.flock(directory, fcntl.LOCK_EX)
        yield directory
    finally:
        os.close(directory)


def new_enrollment_device(db, device):
    current = current_assignment(db, device["device_id"])
    return device["last_seen"] is None and current == {"revision": 1, "mode": "normal", "examId": None}


def enrollment_receipt(path, db):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077 or metadata.st_uid != os.geteuid():
            raise ValueError("Файл регистрации должен принадлежать контроллеру и иметь права 0600")
        contents = source.read(MAX_ENROLLMENT_RECEIPT + 1)
    try:
        if len(contents) > MAX_ENROLLMENT_RECEIPT:
            raise ValueError
        receipt = json.loads(contents, object_pairs_hook=unique_keys)
        if not isinstance(receipt, dict) or receipt.keys() != {"network", "registration", "wazuhKey"}:
            raise ValueError
        network = receipt["network"]
        reg = receipt["registration"]
        if not isinstance(reg, dict) or reg.keys() != {"url", "deviceId", "token"}:
            raise ValueError
        if (
            not valid_code(IDENTIFIER, reg["deviceId"]) or not isinstance(reg["token"], str)
            or not valid_code(BEARER, f"Bearer {reg['token']}")
        ):
            raise ValueError
        url = urlsplit(reg["url"])
        if (
            url.scheme != "https" or url.path != POLL_PATH or url.query or url.fragment
            or url.username is not None or not url.hostname
            or network["ControllerEndpoint"] != {"IP": url.hostname, "Port": url.port or 443}
            or network["WazuhEndpoint"]["Port"] != 1514
            or not ENROLLMENT_KEY.fullmatch(base64.b64decode(receipt["wazuhKey"], validate=True))
        ):
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise ValueError("Недопустимый формат серверного файла регистрации") from None
    device = authenticated_device(db, reg["deviceId"], reg["token"])
    if not new_enrollment_device(db, device):
        raise ValueError("Для окна регистрации требуется новый ПК в исходном обычном режиме")
    return receipt


class EnrollmentSlot:
    def __init__(self, path):
        self.path = path
        self.state = path / "receipt.json"

    def locked(self):
        return locked_private_directory(self.path)

    def write(self, directory, state):
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.path, delete=False) as stream:
            staging = Path(stream.name)
            try:
                json.dump(state, stream, separators=(",", ":"))
                stream.flush()
                os.fsync(stream.fileno())
                staging.replace(self.state)
                os.fsync(directory)
            finally:
                staging.unlink(missing_ok=True)

    def arm(self, receipts, expires, *, replace_unclaimed=False):
        devices = {receipt["registration"]["deviceId"] for receipt in receipts}
        if not devices or len(devices) != len(receipts):
            raise ValueError("Для каждого места нужна отдельная регистрация ПК")
        expires = iso_utc(expires.astimezone(timezone.utc))
        if expires <= iso_utc(utc_now()):
            raise ValueError("Срок регистрации уже истёк")
        self.path.mkdir(mode=0o700, exist_ok=True)
        with self.locked() as directory:
            if self.state.exists():
                previous = self.read()
                if previous["expiresUtc"] > iso_utc(utc_now()) and (
                    not replace_unclaimed or any(place["claimDigest"] for place in previous["places"])
                ):
                    raise ValueError("Окно регистрации уже открыто. Закройте его перед заменой мест")
            self.write(directory, {
                "expiresUtc": expires,
                "places": [{"claimDigest": None, "receipt": receipt} for receipt in receipts],
            })

    def read(self):
        state = json.loads(self.state.read_text(encoding="utf-8"))
        if "places" not in state:
            state["places"] = [{"claimDigest": state.pop("claimDigest"), "receipt": state.pop("receipt")}]
        state["expiresUtc"] = iso_utc(datetime.fromisoformat(state["expiresUtc"]).astimezone(timezone.utc))
        return state

    def disarm(self):
        if not self.path.exists():
            return
        with self.locked() as directory:
            self.state.unlink(missing_ok=True)
            os.fsync(directory)

    def claim(self, claim, db):
        try:
            with self.locked() as directory:
                state = self.read()
                if state["expiresUtc"] <= iso_utc(utc_now()):
                    self.state.unlink()
                    os.fsync(directory)
                    return HTTPStatus.GONE, {"error": "enrollment-expired"}
                digest = token_digest(claim).hex()
                claimed = next((place for place in state["places"] if place["claimDigest"] and
                                secrets.compare_digest(place["claimDigest"], digest)), None)
                place = claimed or next((place for place in state["places"] if place["claimDigest"] is None), None)
                if place is None:
                    return HTTPStatus.CONFLICT, {"error": "enrollment-already-claimed"}
                registration = place["receipt"]["registration"]
                device = authenticated_device(db, registration["deviceId"], registration["token"])
                if claimed is None:
                    if not new_enrollment_device(db, device):
                        return HTTPStatus.GONE, {"error": "enrollment-unavailable"}
                    place["claimDigest"] = digest
                    self.write(directory, state)
                return HTTPStatus.OK, place["receipt"]
        except FileNotFoundError:
            return HTTPStatus.NOT_FOUND, {"error": "enrollment-closed"}


class WazuhEnrollmentError(Exception):
    pass


class WazuhEnrollment:
    def __init__(self, config):
        url = urlsplit(config["url"])
        if (
            url.scheme != "https" or url.path not in ("", "/") or not url.hostname
            or url.username is not None or url.query or url.fragment
            or url.port == 0 or not config["username"] or ":" in config["username"] or not config["password"]
        ):
            raise ValueError
        self.host = url.hostname
        self.port = url.port or 443
        self.context = ssl.create_default_context(cafile=config["caFile"])
        credentials = f"{config['username']}:{config['password']}".encode("utf-8")
        self.authorization = "Basic " + base64.b64encode(credentials).decode("ascii")

    def request(self, method, path, authorization, payload=None):
        headers = {"Authorization": authorization, "Accept": "application/json"}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode("utf-8")
        try:
            with closing(HTTPSConnection(self.host, self.port, timeout=2, context=self.context)) as connection:
                connection.request(method, path, body=body, headers=headers)
                response = connection.getresponse()
                if response.status != HTTPStatus.OK:
                    raise WazuhEnrollmentError
                response = json.loads(response.read(65536))
                if response["error"] != 0:
                    raise WazuhEnrollmentError
                return response["data"]
        except (OSError, HTTPException, ValueError, KeyError, TypeError, RecursionError):
            raise WazuhEnrollmentError from None

    def authorize(self):
        result = self.request("POST", "/security/user/authenticate", self.authorization)
        token = result.get("token") if isinstance(result, dict) else None
        if not valid_code(WAZUH_API_TOKEN, token):
            raise WazuhEnrollmentError
        return "Bearer " + token

    def find_agent(self, authorization, name):
        query = urlencode({"name": name, "select": "id,name", "limit": 2})
        result = self.request("GET", f"/agents?{query}", authorization)
        agents = result.get("affected_items") if isinstance(result, dict) else None
        if agents == []:
            return None
        if (
            not isinstance(agents, list) or len(agents) != 1 or not isinstance(agents[0], dict)
            or agents[0].get("name") != name or not valid_code(WAZUH_AGENT_ID, agents[0].get("id"))
        ):
            raise WazuhEnrollmentError
        return agents[0]["id"]

    def get_or_create(self, name):
        authorization = self.authorize()
        agent_id = self.find_agent(authorization, name)
        if agent_id is None:
            agent = self.request("POST", "/agents", authorization, {"name": name, "ip": "any"})
        else:
            result = self.request("GET", f"/agents/{agent_id}/key", authorization)
            items = result.get("affected_items") if isinstance(result, dict) else None
            if not isinstance(items, list) or len(items) != 1:
                raise WazuhEnrollmentError
            agent = items[0]
        key = agent.get("key") if isinstance(agent, dict) else None
        try:
            decoded = base64.b64decode(key, validate=True)
            if not ENROLLMENT_KEY.fullmatch(decoded):
                raise ValueError
            key_id, key_name, ip, _ = decoded.decode("ascii").split()
            if (
                not valid_code(WAZUH_AGENT_ID, key_id) or key_id != agent.get("id")
                or key_name != name or ip.lower() != "any" or (agent_id is not None and agent_id != key_id)
            ):
                raise ValueError
        except (ValueError, TypeError):
            raise WazuhEnrollmentError from None
        return key

    def revoke(self, name):
        authorization = self.authorize()
        agent_id = self.find_agent(authorization, name)
        if agent_id is None:
            return
        query = urlencode({"agents_list": agent_id, "status": "all", "older_than": "0s", "purge": "true"})
        result = self.request("DELETE", f"/agents?{query}", authorization)
        if not isinstance(result, dict) or result.get("affected_items") != [agent_id]:
            raise WazuhEnrollmentError


class DiagnosticEnrollment:
    def __init__(self, state_path, controller_url, network, wazuh):
        self.path = state_path / "diagnostic-enrollment"
        self.path.mkdir(mode=0o700, exist_ok=True)
        self.controller_url = controller_url
        self.network = network
        self.wazuh = wazuh

    def claim(self, claim, db):
        digest = token_digest(claim)
        with locked_private_directory(self.path):
            row = db.execute("SELECT * FROM diagnostic_claims WHERE claim_digest = ?", (digest,)).fetchone()
            if row is not None and row["revoked"]:
                return HTTPStatus.GONE, {"error": "diagnostic-enrollment-revoked"}
            if row is not None and row["receipt"] is not None:
                receipt = json.loads(row["receipt"])
                registration = receipt["registration"]
                authenticated_device(db, registration["deviceId"], registration["token"])
                return HTTPStatus.OK, receipt

            if row is None:
                device_id = f"diag-{uuid4().hex}"
                # Сохраняем имя до вызова Wazuh, чтобы после обрыва найти уже выданный ключ.
                with db:
                    db.execute("INSERT INTO diagnostic_claims (claim_digest, device_id) VALUES (?, ?)", (digest, device_id))
            else:
                device_id = row["device_id"]
            key = self.wazuh.get_or_create(device_id)
            with db:
                token = register(db, device_id)
                receipt = {
                    "network": self.network,
                    "registration": {"url": self.controller_url, "deviceId": device_id, "token": token},
                    "wazuhKey": key,
                }
                db.execute("UPDATE diagnostic_claims SET receipt = ? WHERE claim_digest = ?", (json.dumps(receipt), digest))
            return HTTPStatus.OK, receipt

    def revoke(self, device_id, db):
        with locked_private_directory(self.path):
            with db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT revoked FROM diagnostic_claims WHERE device_id = ?", (device_id,)).fetchone()
                if row is None:
                    raise ValueError("Тестовая регистрация не найдена")
                if not row["revoked"]:
                    if device_row(db, device_id) is not None:
                        assign_locked(db, device_id, None)
                        db.execute("UPDATE devices SET token_digest = ? WHERE device_id = ?", (secrets.token_bytes(32), device_id))
                    db.execute("UPDATE diagnostic_claims SET receipt = NULL, revoked = 1 WHERE device_id = ?", (device_id,))
            # Сбой менеджера не возвращает доступ к контроллеру. Повтор команды завершает отзыв Wazuh.
            self.wazuh.revoke(device_id)


def diagnostic_enrollment(path, state_path):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077 or metadata.st_uid != os.geteuid():
            raise ValueError("Файл тестовой регистрации должен принадлежать контроллеру и иметь права 0600")
        contents = source.read(MAX_ENROLLMENT_RECEIPT + 1)
    try:
        if len(contents) > MAX_ENROLLMENT_RECEIPT:
            raise ValueError
        config = json.loads(contents, object_pairs_hook=unique_keys)
        if not isinstance(config, dict) or config.keys() != {"controllerUrl", "network", "wazuhApi"}:
            raise ValueError
        url = urlsplit(config["controllerUrl"])
        network = config["network"]
        if (
            url.scheme != "https" or url.path != POLL_PATH or url.query or url.fragment or not url.hostname
            or url.username is not None or url.port == 0
            or network["ControllerEndpoint"] != {"IP": url.hostname, "Port": url.port or 443}
            or network["WazuhEndpoint"]["Port"] != 1514
        ):
            raise ValueError
        wazuh = config["wazuhApi"]
        if not isinstance(wazuh, dict) or wazuh.keys() != {"url", "caFile", "username", "password"}:
            raise ValueError
        if not all(isinstance(value, str) and value for value in wazuh.values()) or not Path(wazuh["caFile"]).is_absolute():
            raise ValueError
        wazuh = WazuhEnrollment(wazuh)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise ValueError("Недопустимая конфигурация тестовой регистрации или сертификата Wazuh API") from None
    return DiagnosticEnrollment(state_path, config["controllerUrl"], network, wazuh)


class FileTraceStore:
    def __init__(self, path):
        self.path = path

    def available(self):
        try:
            return private_directory(self.path.lstat())
        except FileNotFoundError:
            return False

    def check_capacity(self, length):
        volume = os.statvfs(self.path)
        if length + FILE_TRACE_DISK_RESERVE > volume.f_bavail * volume.f_frsize:
            raise FileTraceError(HTTPStatus.INSUFFICIENT_STORAGE, "file-trace-capacity")

    def copy_and_check(self, incoming, set_timeout, length, digest, archive=None):
        checksum = hashlib.sha256()
        deadline = monotonic() + FILE_TRACE_TOTAL_SECONDS
        remaining = length
        while remaining:
            seconds_left = deadline - monotonic()
            if seconds_left <= 0:
                raise TimeoutError
            set_timeout(min(FILE_TRACE_IDLE_SECONDS, seconds_left))
            chunk = incoming.read1(min(FILE_TRACE_CHUNK, remaining))
            if not chunk:
                raise FileTraceError(HTTPStatus.BAD_REQUEST, "incomplete-body")
            if archive is not None:
                self.check_capacity(len(chunk))
                archive.write(chunk)
            checksum.update(chunk)
            remaining -= len(chunk)
        if not secrets.compare_digest(checksum.hexdigest(), digest):
            raise FileTraceError(HTTPStatus.BAD_REQUEST, "file-trace-digest-mismatch")

    def already_sealed(self, final, digest, length):
        if not final.exists():
            return False
        try:
            stored = (final / f"{digest}.zip").lstat()
        except FileNotFoundError:
            raise FileTraceError(HTTPStatus.CONFLICT, "file-trace-already-sealed") from None
        if not stat.S_ISREG(stored.st_mode) or stat.S_IMODE(stored.st_mode) != 0o600 or stored.st_size != length:
            raise FileTraceError(HTTPStatus.CONFLICT, "file-trace-already-sealed")
        return True

    def save(self, device_id, revision, digest, incoming, set_timeout, length):
        report_id = hashlib.sha256(f"file-trace:v1:{device_id}:{revision}".encode("ascii")).hexdigest()[:32]
        final = self.path / report_id
        directory = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if not private_directory(os.fstat(directory)):
                raise FileTraceError(HTTPStatus.NOT_FOUND, "not-found")
            if self.already_sealed(final, digest, length):
                self.copy_and_check(incoming, set_timeout, length, digest)
                os.fsync(directory)
                return HTTPStatus.OK, report_id

            self.check_capacity(length)
            with TemporaryDirectory(prefix=".incoming-", dir=self.path) as staging_path:
                staging = Path(staging_path)
                descriptor = os.open(staging / f"{digest}.zip", os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
                with os.fdopen(descriptor, "w+b") as archive:
                    self.copy_and_check(incoming, set_timeout, length, digest, archive)
                    archive.seek(0)
                    if archive.read(4) not in (b"PK\x03\x04", b"PK\x05\x06") or not is_zipfile(archive):
                        raise FileTraceError(HTTPStatus.BAD_REQUEST, "invalid-zip")
                    os.fsync(archive.fileno())
                staging_dir = os.open(staging, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(staging_dir)
                    try:
                        staging.rename(final)
                    except OSError as error:
                        if error.errno not in (errno.EEXIST, errno.ENOTEMPTY) or not self.already_sealed(final, digest, length):
                            raise
                        os.fsync(directory)
                        return HTTPStatus.OK, report_id
                    os.fsync(directory)
                finally:
                    os.close(staging_dir)
            return HTTPStatus.CREATED, report_id
        finally:
            os.close(directory)


class DiagnosticStore:
    def __init__(self, path):
        self.path = path

    def available(self):
        try:
            return private_directory(self.path.lstat())
        except FileNotFoundError:
            return False

    def save(self, body):
        report_id = hashlib.sha256(body).hexdigest()[:32]
        final = self.path / f"{report_id}.zip"
        with locked_private_directory(self.path) as directory:
            if final.exists():
                flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
                with os.fdopen(os.open(final, flags), "rb") as source:
                    metadata = os.fstat(source.fileno())
                    if (
                        not stat.S_ISREG(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) != 0o600
                        or metadata.st_uid != os.geteuid() or metadata.st_size != len(body)
                        or source.read(len(body)) != body
                    ):
                        raise OSError("diagnostics-archive-mismatch")
                os.fsync(directory)
                return report_id

            archives = [entry.stat() for entry in self.path.glob("*.zip")]
            if (
                len(archives) >= MAX_DIAGNOSTICS_REPORTS
                or sum(entry.st_size for entry in archives) + len(body) > MAX_DIAGNOSTICS_STORAGE
            ):
                return None
            with NamedTemporaryFile(dir=self.path, prefix=".incoming-", delete=False) as stream:
                temporary = Path(stream.name)
                try:
                    stream.write(body)
                    stream.flush()
                    os.fsync(stream.fileno())
                    temporary.rename(final)
                    os.fsync(directory)
                finally:
                    temporary.unlink(missing_ok=True)
            return report_id


class ControllerHTTPServer(ThreadingHTTPServer):
    # Клиенты одного экзамена могут начать выгрузку одновременно после normal.
    request_queue_size = 128


class PollHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, _format, *_values):
        pass

    def reply(self, status_code, obj, *, support=False, assignment_boot_utc=None):
        body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        if assignment_boot_utc:
            self.send_header("X-ExamLab-Assignment-Boot", assignment_boot_utc)
        if support:
            self.send_header("X-ExamLab-Support", "1")
            self.send_header("X-ExamLab-Admin-Label", "1")
        self.end_headers()
        self.wfile.write(body)

    def trusted_proxy(self):
        token = getattr(self.server, "teacher_proxy_token", None)
        proof = self.headers.get_all(TEACHER_PROXY_HEADER, [])
        return (
            token is not None and len(proof) == 1 and valid_code(TEACHER_PROXY_TOKEN, proof[0])
            and secrets.compare_digest(token, proof[0])
        )

    def do_GET(self):
        if self.path != TEACHER_PATH or not self.trusted_proxy():
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not-found"})
            return
        now = utc_now()
        try:
            with closing(connect(self.server.db_path, read_only=True)) as db, db:
                snapshots = readiness_snapshots(db, now)
        except sqlite3.Error:
            self.reply(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "database-unavailable"})
            return
        body = readiness_html(snapshots, now).encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Language", "ru")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path == LTI_BINDING_PATH:
            self.receive_lti_binding()
            return
        if self.path == LTI_CERTIFICATE_PATH:
            self.receive_guest_certificate()
            return
        if self.path == ENROLLMENT_PATH:
            self.receive_enrollment()
            return
        if self.path == RECOVERY_KEY_PATH:
            self.receive_recovery_key()
            return
        if self.path == DIAGNOSTICS_PATH:
            self.receive_diagnostics()
            return
        if self.path == FILE_TRACE_PATH:
            self.receive_file_trace()
            return
        if self.path != POLL_PATH:
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not-found"})
            return
        auth = self.headers.get_all("Authorization", [])
        bearer = BEARER.fullmatch(auth[0]) if len(auth) == 1 else None
        if bearer is None:
            self.reply(HTTPStatus.UNAUTHORIZED, {"error": "invalid-credentials"})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,12}", lengths[0]) or "Transfer-Encoding" in self.headers:
            self.reply(HTTPStatus.BAD_REQUEST, {"error": "invalid-content-length"})
            return
        length = int(lengths[0])
        if length > MAX_BODY:
            self.reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body-too-large"})
            return
        if self.headers.get_content_type() != "application/json":
            self.reply(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "invalid-content-type"})
            return
        try:
            body = self.rfile.read(length)
            if len(body) != length:
                raise RequestError("incomplete-body")
            device_id, result, readiness, client = parse_poll(body)
            with closing(connect(self.server.db_path)) as db, db:
                response = poll(db, device_id, bearer[1], result, readiness, client)
                bound_boot = assignment_boot(db, device_id, response["revision"]) if response["mode"] == "exam" else None
        except RequestError as error:
            self.reply(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        except PermissionError:
            self.reply(HTTPStatus.UNAUTHORIZED, {"error": "invalid-credentials"})
        except sqlite3.Error:
            self.reply(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "database-unavailable"})
        else:
            self.reply(HTTPStatus.OK, response, support=True, assignment_boot_utc=bound_boot)

    def receive_recovery_key(self):
        expected_key_id = getattr(self.server, "recovery_key_id", None)
        if expected_key_id is None:
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not-found"})
            return
        auth = self.headers.get_all("Authorization", [])
        bearer = BEARER.fullmatch(auth[0]) if len(auth) == 1 else None
        if bearer is None:
            self.reply(HTTPStatus.UNAUTHORIZED, {"error": "invalid-credentials"})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,12}", lengths[0]) or "Transfer-Encoding" in self.headers:
            self.reply(HTTPStatus.BAD_REQUEST, {"error": "invalid-content-length"})
            return
        length = int(lengths[0])
        if length > MAX_RECOVERY_BODY:
            self.reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body-too-large"})
            return
        if len(self.headers.get_all("Content-Type", [])) != 1 or self.headers.get_content_type() != "application/json":
            self.reply(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "invalid-content-type"})
            return
        try:
            body = self.rfile.read(length)
            if len(body) != length:
                raise RequestError("incomplete-body")
            with closing(connect(self.server.db_path)) as db, db:
                status_code, error = save_recovery_key(db, expected_key_id, bearer[1], body)
        except RequestError as error:
            self.reply(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        except PermissionError:
            self.reply(HTTPStatus.UNAUTHORIZED, {"error": "invalid-credentials"})
        except TimeoutError:
            self.reply(HTTPStatus.REQUEST_TIMEOUT, {"error": "recovery-key-timeout"})
        except sqlite3.Error:
            self.reply(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "database-unavailable"})
        else:
            if status_code != HTTPStatus.NO_CONTENT:
                self.reply(status_code, {"error": error})
                return
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

    def receive_guest_certificate(self):
        issuer = getattr(self.server, "lti_issuer", None)
        if issuer is None:
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not-found"})
            return
        auth = self.headers.get_all("Authorization", [])
        bearer = BEARER.fullmatch(auth[0]) if len(auth) == 1 else None
        if bearer is None:
            self.reply(HTTPStatus.UNAUTHORIZED, {"error": "invalid-credentials"})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,12}", lengths[0]) or "Transfer-Encoding" in self.headers:
            self.reply(HTTPStatus.BAD_REQUEST, {"error": "invalid-content-length"})
            return
        length = int(lengths[0])
        if length > MAX_BODY:
            self.reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body-too-large"})
            return
        if len(self.headers.get_all("Content-Type", [])) != 1 or self.headers.get_content_type() != "application/json":
            self.reply(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "invalid-content-type"})
            return
        try:
            body = self.rfile.read(length)
            if len(body) != length:
                raise RequestError("incomplete-body")
            with closing(connect(self.server.db_path)) as db, db:
                response = issue_guest_certificate(db, issuer, self.server.automatic_lti_exams, bearer[1], body)
        except RequestError as error:
            self.reply(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        except PermissionError as error:
            status = HTTPStatus.UNAUTHORIZED if str(error) == "invalid-credentials" else HTTPStatus.FORBIDDEN
            self.reply(status, {"error": str(error)})
        except (CertificateUnavailable, sqlite3.Error):
            self.reply(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "certificate-issuance-unavailable"})
        except ValueError:
            self.reply(HTTPStatus.CONFLICT, {"error": "guest-certificate-conflict"})
        except TimeoutError:
            self.reply(HTTPStatus.REQUEST_TIMEOUT, {"error": "guest-certificate-timeout"})
        else:
            self.reply(HTTPStatus.OK, response)

    def receive_lti_binding(self):
        token = getattr(self.server, "lti_binding_token", None)
        if token is None:
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not-found"})
            return
        auth = self.headers.get_all("Authorization", [])
        bearer = LTI_BEARER.fullmatch(auth[0]) if len(auth) == 1 else None
        if bearer is None or not secrets.compare_digest(token, bearer[1]):
            self.reply(HTTPStatus.UNAUTHORIZED, {"error": "invalid-credentials"})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,12}", lengths[0]) or "Transfer-Encoding" in self.headers:
            self.reply(HTTPStatus.BAD_REQUEST, {"error": "invalid-content-length"})
            return
        length = int(lengths[0])
        if length > MAX_BODY:
            self.reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body-too-large"})
            return
        if len(self.headers.get_all("Content-Type", [])) != 1 or self.headers.get_content_type() != "application/json":
            self.reply(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "invalid-content-type"})
            return
        try:
            body = self.rfile.read(length)
            if len(body) != length:
                raise RequestError("incomplete-body")
            try:
                payload = json.loads(body.decode("utf-8"), object_pairs_hook=unique_keys)
            except (ValueError, RecursionError):
                raise RequestError("invalid-json") from None
            with closing(connect(self.server.db_path)) as db, db:
                result = record_lti_binding(
                    db, payload, automatic_issuance_exams=(
                        self.server.automatic_lti_exams if getattr(self.server, "lti_issuer", None) else ()
                    ),
                )
        except RequestError as error:
            self.reply(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        except TimeoutError:
            self.reply(HTTPStatus.REQUEST_TIMEOUT, {"error": "lti-binding-timeout"})
        except sqlite3.Error:
            self.reply(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "database-unavailable"})
        else:
            if result == HTTPStatus.NO_CONTENT:
                self.send_response(result)
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
            else:
                self.reply(result, {"error": "lti-binding-unavailable"})

    def receive_enrollment(self):
        if not self.trusted_proxy():
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not-found"})
            return
        if not enrollment_client_allowed(self.headers.get_all("X-ExamLab-Client-Address", [])):
            self.reply(HTTPStatus.FORBIDDEN, {"error": "client-network-denied"})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,3}", lengths[0]) or "Transfer-Encoding" in self.headers:
            self.reply(HTTPStatus.BAD_REQUEST, {"error": "invalid-content-length"})
            return
        length = int(lengths[0])
        if length > 512:
            self.reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body-too-large"})
            return
        if self.headers.get_content_type() != "application/json":
            self.reply(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "invalid-content-type"})
            return
        try:
            body = self.rfile.read(length)
            if len(body) != length:
                raise RequestError("incomplete-body")
            try:
                payload = json.loads(body, object_pairs_hook=unique_keys)
            except (ValueError, RecursionError):
                raise RequestError("invalid-json") from None
            if not isinstance(payload, dict) or payload.keys() != {"claim"} or not valid_code(ENROLLMENT_CLAIM, payload["claim"]):
                raise RequestError("invalid-enrollment-claim")
            pilot = getattr(self.server, "diagnostic_enrollment", None)
            slot = pilot or EnrollmentSlot(self.server.db_path.parent / "windows-enrollment")
            with closing(connect(self.server.db_path, read_only=pilot is None)) as db:
                status_code, response = slot.claim(payload["claim"], db)
        except RequestError as error:
            status_code, response = HTTPStatus.BAD_REQUEST, {"error": str(error)}
        except TimeoutError:
            status_code, response = HTTPStatus.REQUEST_TIMEOUT, {"error": "enrollment-timeout"}
        except PermissionError:
            status_code, response = HTTPStatus.GONE, {"error": "enrollment-unavailable"}
        except WazuhEnrollmentError:
            status_code, response = HTTPStatus.SERVICE_UNAVAILABLE, {"error": "diagnostic-wazuh-unavailable"}
        except (OSError, sqlite3.Error, ValueError, KeyError, TypeError):
            status_code, response = HTTPStatus.SERVICE_UNAVAILABLE, {"error": "enrollment-unavailable"}
        self.reply(status_code, response)

    def receive_file_trace(self):
        def exact_header(name):
            values = self.headers.get_all(name, [])
            return values[0] if len(values) == 1 else None

        try:
            store = getattr(self.server, "file_trace_store", None)
            if store is None or not store.available():
                raise FileTraceError(HTTPStatus.NOT_FOUND, "not-found")
            authorization = exact_header("Authorization")
            bearer = BEARER.fullmatch(authorization) if authorization else None
            if bearer is None:
                raise FileTraceError(HTTPStatus.UNAUTHORIZED, "invalid-credentials")
            device_id = exact_header("X-ExamLab-Device")
            revision = exact_header("X-ExamLab-Revision")
            digest = exact_header("X-ExamLab-Trace-Sha256")
            if (
                not valid_code(IDENTIFIER, device_id) or not valid_code(FILE_TRACE_REVISION, revision)
                or int(revision) > MAX_REVISION or not valid_code(FILE_TRACE_DIGEST, digest)
            ):
                raise FileTraceError(HTTPStatus.BAD_REQUEST, "invalid-file-trace-headers")
            length = exact_header("Content-Length")
            if not valid_code(FILE_TRACE_LENGTH, length) or "Transfer-Encoding" in self.headers:
                raise FileTraceError(HTTPStatus.BAD_REQUEST, "invalid-content-length")
            if exact_header("Content-Type") is None or self.headers.get_content_type() != "application/zip":
                raise FileTraceError(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "invalid-content-type")
            revision = int(revision)
            with closing(connect(self.server.db_path, read_only=True)) as db:
                try:
                    allowed = file_trace_authorized(db, device_id, bearer[1], revision)
                except PermissionError as error:
                    raise FileTraceError(HTTPStatus.UNAUTHORIZED, "invalid-credentials") from error
            if not allowed:
                raise FileTraceError(HTTPStatus.FORBIDDEN, "file-trace-assignment-required")
            status, report_id = store.save(device_id, revision, digest.lower(), self.rfile, self.connection.settimeout, int(length))
            answer = {"reportId": report_id}
        except FileTraceError as error:
            status, answer = error.status, {"error": str(error)}
        except TimeoutError:
            status, answer = HTTPStatus.REQUEST_TIMEOUT, {"error": "file-trace-timeout"}
        except sqlite3.Error:
            status, answer = HTTPStatus.SERVICE_UNAVAILABLE, {"error": "database-unavailable"}
        except OSError as error:
            if error.errno in (errno.ENOSPC, errno.EDQUOT):
                status, answer = HTTPStatus.INSUFFICIENT_STORAGE, {"error": "file-trace-capacity"}
            else:
                status, answer = HTTPStatus.SERVICE_UNAVAILABLE, {"error": "file-trace-unavailable"}
        try:
            self.connection.settimeout(5)
            self.reply(status, answer)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    def receive_diagnostics(self):
        store = getattr(self.server, "diagnostics_store", None)
        if store is None or not store.available():
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not-found"})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,12}", lengths[0]) or "Transfer-Encoding" in self.headers:
            self.reply(HTTPStatus.BAD_REQUEST, {"error": "invalid-content-length"})
            return
        length = int(lengths[0])
        if length > MAX_DIAGNOSTICS_BODY:
            self.reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body-too-large"})
            return
        if self.headers.get_content_type() != "application/zip":
            self.reply(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "invalid-content-type"})
            return
        try:
            body = self.rfile.read(length)
            if len(body) != length or not body.startswith(b"PK\x03\x04") or not is_zipfile(BytesIO(body)):
                self.reply(HTTPStatus.BAD_REQUEST, {"error": "invalid-zip"})
                return
            report_id = store.save(body)
        except (OSError, ValueError) as error:
            code = "diagnostics-capacity" if getattr(error, "errno", None) in (errno.ENOSPC, errno.EDQUOT) else "diagnostics-unavailable"
            self.reply(HTTPStatus.SERVICE_UNAVAILABLE, {"error": code})
            return
        if report_id is None:
            self.reply(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "diagnostics-capacity"})
            return
        self.reply(HTTPStatus.CREATED, {"reportId": report_id})


def private_db_path(path):
    path = path.resolve()
    if path.parent.stat().st_mode & 0o077:
        raise ValueError("Ограничьте доступ к каталогу БД до 0700")
    if path.exists() and path.stat().st_mode & 0o077:
        raise ValueError("Ограничьте доступ к файлу БД до 0600")
    return path


def read_private_hex_token(path, service):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as token_file:
        metadata = os.fstat(token_file.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077 or metadata.st_uid != os.geteuid():
            raise ValueError("Владелец файла секрета должен совпадать с учётной записью контроллера, права 0600 или строже")
        try:
            token = token_file.read(66).decode("ascii").removesuffix("\n")
        except UnicodeDecodeError:
            raise ValueError(f"Недопустимый формат секрета {service}") from None
    if not valid_code(TEACHER_PROXY_TOKEN, token):
        raise ValueError(f"Недопустимый формат секрета {service}")
    return token


def read_teacher_proxy_token(path):
    return read_private_hex_token(path, "Nginx")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="Контроллер локального стенда exam-lab")
    parser.add_argument("--db", required=True, type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    serve_cmd = commands.add_parser("serve", help="Запустить HTTP за локальным Nginx")
    serve_cmd.add_argument("--port", default=21651, type=int, metavar="PORT")
    serve_cmd.add_argument("--teacher-proxy-token-file", type=Path, metavar="PATH")
    serve_cmd.add_argument("--lti-binding-token-file", type=Path, metavar="PATH")
    serve_cmd.add_argument("--lti-issuer-directory", type=Path, metavar="PATH",
                           help="Защищённый каталог выделенного удостоверяющего центра Guest")
    serve_cmd.add_argument("--automatic-lti-exam", action="append", default=[], metavar="EXAM_ID",
                           help="Требовать подтверждённое имя LTI для указанного экзамена")
    serve_cmd.add_argument("--diagnostic-enrollment-config", type=Path, metavar="PATH")
    serve_cmd.add_argument("--recovery-key-id", metavar="SHA256",
                           help="Принимать квитанции только для этого SHA-256 DER открытого ключа восстановления")
    serve_cmd.add_argument("--teacher-socket", type=Path, metavar="PATH")
    serve_cmd.add_argument("--teacher-version", metavar="VERSION")
    serve_cmd.add_argument("--owner-uid", type=int, metavar="UID")
    serve_cmd.add_argument("--teacher-uid", type=int, action="append", default=[], metavar="UID")
    for command in ("register", "rotate-token", "assign", "status", "confirm-guest"):
        commands.add_parser(command).add_argument("device_id")
    arm = commands.add_parser("arm-enrollment", help="Открыть регистрацию подготовленных ПК")
    arm.add_argument("--receipt", required=True, action="append", type=Path, metavar="PATH")
    arm.add_argument("--minutes", type=int, default=20, choices=range(5, 61), metavar="MINUTES")
    commands.add_parser("close-enrollment", help="Закрыть окно регистрации и удалить временные данные")
    revoke = commands.add_parser("revoke-diagnostic-enrollment", help="Отозвать ключи тестового ПК")
    revoke.add_argument("device_id")
    revoke.add_argument("--diagnostic-enrollment-config", required=True, type=Path, metavar="PATH")
    commands.add_parser("readiness", help="Показать готовность зарегистрированных ПК")
    roster = commands.add_parser("clear-tui-roster", help="Показывать в TUI места с новой установкой")
    roster.add_argument("--restore", action="store_true", help="Снова показывать прежние места")
    lti_certificate = commands.add_parser("bind-lti-certificate", help="Закрепить сертификат за текущим пилотным Guest")
    lti_certificate.add_argument("device_id")
    lti_certificate.add_argument("--exam-id", required=True)
    lti_certificate.add_argument("--cert-id", required=True)
    lti_certificate.add_argument("--revision", required=True, type=int)
    lti_certificate.add_argument("--boot-utc", required=True)
    lti_certificate.add_argument("--guest-session-id", required=True)
    lti_certificate.add_argument("--minutes", type=int, default=15, choices=range(1, 31), metavar="MINUTES")
    lti_revoke = commands.add_parser("revoke-lti-certificate", help="Отозвать привязку сертификата LTI")
    lti_revoke.add_argument("--cert-id", required=True)
    commands.choices["assign"].add_argument("mode", choices=("normal", "exam"))
    commands.choices["assign"].add_argument("--exam-id")
    commands.choices["status"].add_argument("--stale-after", default=READINESS_TIMEOUT, type=int, metavar="SECONDS")
    confirm = commands.choices["confirm-guest"]
    confirm.add_argument("--revision", required=True, type=int)
    confirm.add_argument("--boot-utc", required=True)
    confirm.add_argument("--guest-session-id", required=True)
    confirm.add_argument("--file-probe", required=True, action="store_true")
    confirm.add_argument("--project", required=True, action="store_true")
    confirm.add_argument("--wazuh", required=True, action="store_true")
    args = parser.parse_args()
    command = args.command
    if command == "serve" and not 1 <= args.port <= 65535:
        parser.error("Порт должен быть в диапазоне от 1 до 65535")
    if command == "serve" and args.recovery_key_id is not None and not valid_code(RECOVERY_KEY_ID, args.recovery_key_id):
        parser.error("Идентификатор ключа восстановления состоит из 64 строчных шестнадцатеричных цифр")
    if command == "serve" and (
        bool(args.teacher_socket) != (args.owner_uid is not None)
        or (args.teacher_socket and not valid_code(VERSION, args.teacher_version))
        or (args.teacher_socket is None and (args.teacher_uid or args.teacher_version is not None))
        or (args.teacher_socket and any(not 1 <= uid < 4_294_967_295 for uid in (args.owner_uid, *args.teacher_uid)))
    ):
        parser.error("Для Unix-сокета TUI задайте версию комплекта, ненулевой UID владельца и, при необходимости, UID преподавателей")
    if command == "serve" and args.automatic_lti_exam and (
        not args.teacher_socket or not args.lti_binding_token_file
        or any(not valid_code(IDENTIFIER, exam_id) or exam_id.startswith(FILE_TRACE_EXAM_PREFIX)
               for exam_id in args.automatic_lti_exam)
    ):
        parser.error("Для автоматического LTI задайте допустимый экзамен, сокет TUI и файл токена LTI")
    if command == "serve" and args.lti_issuer_directory and not args.automatic_lti_exam:
        parser.error("Выдачу сертификатов включают только для явно настроенного автоматического экзамена")
    if hasattr(args, "device_id") and not valid_code(IDENTIFIER, args.device_id):
        parser.error("Недопустимый идентификатор устройства")
    if command == "revoke-diagnostic-enrollment" and not valid_code(DIAGNOSTIC_DEVICE_ID, args.device_id):
        parser.error("Требуется идентификатор тестового устройства")
    if command == "assign" and (
        (args.mode == "exam" and not valid_code(IDENTIFIER, args.exam_id))
        or (args.mode == "normal" and args.exam_id is not None)
    ):
        parser.error("Допустимый --exam-id требуется для exam; у normal идентификатора нет")
    if command == "status" and args.stale_after < 1:
        parser.error("--stale-after должен быть больше нуля")
    if command == "confirm-guest" and (
        not 1 <= args.revision <= MAX_REVISION or not valid_utc(args.boot_utc)
        or not valid_code(IDENTIFIER, args.guest_session_id)
    ):
        parser.error("Недопустимая ревизия, время загрузки или идентификатор сеанса Guest")
    try:
        path = private_db_path(args.db)
        pilot_config = getattr(args, "diagnostic_enrollment_config", None)
        pilot = diagnostic_enrollment(pilot_config, path.parent) if pilot_config else None
        create = command == "register" or (command == "serve" and pilot is not None)
        with closing(connect(path, create=create)) as db, db:
            schema = SCHEMA if create else READINESS_SCHEMA + CAMPAIGN_SCHEMA
            db.executescript(schema + (DIAGNOSTIC_ENROLLMENT_SCHEMA if pilot is not None else ""))
            migrate_assignment_history(db)
            migrate_exam_windows(db)
            if command == "serve":
                db.execute("SELECT 1 FROM devices LIMIT 1")
            elif command in ("register", "rotate-token"):
                result = register(db, args.device_id, rotate=command == "rotate-token")
            elif command == "assign":
                result = assign(db, args.device_id, args.exam_id)
            elif command == "confirm-guest":
                result = confirm_guest(db, args.device_id, args.revision, args.boot_utc, args.guest_session_id)
            elif command == "bind-lti-certificate":
                target = {"revision": args.revision, "bootUtc": args.boot_utc, "guestSessionId": args.guest_session_id}
                bind_lti_certificate(db, args.cert_id, args.exam_id, args.device_id, target, minutes=args.minutes)
                result = "Сертификат закреплён за текущим Guest"
            elif command == "revoke-lti-certificate":
                revoke_lti_certificate(db, args.cert_id)
                result = "Привязка сертификата LTI отозвана"
            elif command == "readiness":
                result = readiness_table(db)
            elif command == "clear-tui-roster":
                db.execute("BEGIN IMMEDIATE")
                if args.restore:
                    db.execute("DELETE FROM teacher_roster WHERE id = 1")
                    result = "Прежний список TUI восстановлен"
                else:
                    cutoff = iso_utc(utc_now())
                    db.execute("INSERT OR REPLACE INTO teacher_roster VALUES (1, ?)", (cutoff,))
                    result = f"Список TUI очищен. Новые установки после {cutoff}"
            elif command == "revoke-diagnostic-enrollment":
                pilot.revoke(args.device_id, db)
                result = "Ключи тестового ПК отозваны"
            elif command in ("arm-enrollment", "close-enrollment"):
                slot = EnrollmentSlot(path.parent / "windows-enrollment")
                if command == "arm-enrollment":
                    receipts = [enrollment_receipt(path, db) for path in args.receipt]
                    slot.arm(receipts, utc_now() + timedelta(minutes=args.minutes))
                    result = f"Регистрация открыта. Подготовлено мест: {len(receipts)}"
                else:
                    slot.disarm()
                    result = "Окно регистрации закрыто"
            else:
                result = status(db, args.device_id, args.stale_after)
        if command == "serve":
            teacher_proxy_token = None
            if args.teacher_proxy_token_file:
                try:
                    teacher_proxy_token = read_teacher_proxy_token(args.teacher_proxy_token_file)
                except (OSError, ValueError):
                    # Ошибка настройки панели оставляет доступным опрос Windows.
                    pass
            lti_binding_token = None
            if args.lti_binding_token_file:
                lti_binding_token = read_private_hex_token(args.lti_binding_token_file, "LTI")
                if lti_binding_token == teacher_proxy_token:
                    raise ValueError("Для LTI требуется отдельный секрет")
            lti_issuer = GuestCertificateIssuer(args.lti_issuer_directory) if args.lti_issuer_directory else None
            teacher = nullcontext()
            if args.teacher_socket:
                try:
                    owner_name = pwd.getpwuid(args.owner_uid).pw_name
                except KeyError:
                    raise ValueError("Локальная учётная запись владельца TUI не найдена") from None
                if not valid_code(IDENTIFIER, owner_name):
                    raise ValueError("Недопустимое имя учётной записи владельца TUI")
                teacher = serve_teacher(
                    args.teacher_socket, (args.owner_uid, *args.teacher_uid),
                    lambda uid, request: teacher_dispatch(
                        path, args.owner_uid, args.teacher_version, uid, request,
                        automatic_lti_exams=args.automatic_lti_exam,
                    ),
                )
            with ControllerHTTPServer(("127.0.0.1", args.port), PollHandler) as server, teacher:
                server.db_path = path
                server.lti_binding_token = lti_binding_token
                server.lti_issuer = lti_issuer
                server.automatic_lti_exams = frozenset(args.automatic_lti_exam)
                server.diagnostic_enrollment = pilot
                server.recovery_key_id = args.recovery_key_id
                server.diagnostics_store = DiagnosticStore(path.parent / "diagnostics")
                server.file_trace_store = FileTraceStore(path.parent / "file-traces")
                server.teacher_proxy_token = teacher_proxy_token
                server.serve_forever()
        else:
            print(result if isinstance(result, str) else json.dumps(result, indent=2))
    except WazuhEnrollmentError:
        parser.exit(1, "Отзыв на контроллере сохранён. Повторите команду после восстановления Wazuh API.\n")
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Ошибка контроллера: {error}\n")
    except KeyboardInterrupt:
        return


if __name__ == "__main__":
    main()
