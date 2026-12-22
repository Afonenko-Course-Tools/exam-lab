"""Ограничения и константы протокола контроллера."""

import re
from datetime import timedelta


POLL_PATH = "/exam/v1/poll"


ENROLLMENT_PATH = "/install/enroll"


RECOVERY_KEY_PATH = "/install/recovery-key"


RECOVERY_KEY_ID = re.compile(r"[0-9a-f]{64}")


SSH_HOST_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")


RECOVERY_CIPHERTEXT_BYTES = 384


MAX_RECOVERY_BODY = 1024


ENROLLMENT_CLAIM = re.compile(r"[0-9a-f]{64}")


ENROLLMENT_KEY = re.compile(
    rb"[0-9]{3,8} [A-Za-z0-9_.-]+ [A-Za-z0-9.:/_-]+ [A-Fa-f0-9]{64}"
)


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


UTC_MILLIS = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z"
)


BEARER = re.compile(r"Bearer ([A-Za-z0-9_-]{43})", re.IGNORECASE | re.ASCII)


TEACHER_PROXY_TOKEN = re.compile(r"[0-9a-f]{64}")


OUTCOMES = ("applied", "source-applied", "blocked", "error", "overridden")


ASSIGNMENT_FIELDS = {"revision", "mode", "examId"}


RESULT_FIELDS = ASSIGNMENT_FIELDS | {"outcome", "reason", "fullReady", "observedUtc"}


READINESS_FIELDS = {
    "revision",
    "bootUtc",
    "observedUtc",
    "machineReady",
    "guestSessionId",
}


SESSION_FIELDS = ("revision", "bootUtc", "guestSessionId")


ALERT_FIELDS = set(SESSION_FIELDS) | {
    "alertId",
    "reason",
    "phase",
    "receivedUtc",
    "shownUtc",
    "acknowledgedUtc",
    "acknowledgedBy",
    "acknowledgementId",
}


ALERT_TARGET_FIELDS = (*SESSION_FIELDS, "alertId")


ALERT_ACK_TIMEOUT = 90


SELECTED_SCOPE = "strict-selected"


TEACHER_ACTIONS = {
    "start-exam": set(),
    "end-exam": set(),
    "list": set(),
    "details": {"deviceId"},
    "bind": {"deviceId", "student"},
    "move": {"deviceId", "destination"},
    "exam": {"devices"},
    "normal": {"devices"},
    "guest": {"deviceId", "target", "checks"},
    "submit": {"deviceId", "target"},
    "dismiss": {"deviceId", "target"},
    "recover-normal": {"deviceId", "revision"},
}


DIAGNOSTICS_PATH = "/install/diagnostics"


MAX_DIAGNOSTICS_BODY = 8 * 1024 * 1024


# Место для Check, Apply, Verify и повторов без вытеснения предыдущих отчётов.
MAX_DIAGNOSTICS_STORAGE = 256 * 1024 * 1024
DIAGNOSTICS_DISK_RESERVE = 128 * 1024 * 1024


MAX_DIAGNOSTICS_REPORTS = 512


FILE_TRACE_PATH = "/exam/v1/file-trace"


FILE_TRACE_CHUNK = 1024 * 1024


FILE_TRACE_IDLE_SECONDS = 120


FILE_TRACE_TOTAL_SECONDS = 120 * 60


FILE_TRACE_DISK_RESERVE = 128 * 1024 * 1024


FILE_TRACE_DIGEST = re.compile(r"[0-9A-Fa-f]{64}")


FILE_TRACE_LENGTH = re.compile(r"[1-9][0-9]{0,19}")


FILE_TRACE_REVISION = re.compile(r"[1-9][0-9]{0,9}")


WPR_SUMMARY_PATH = "/exam/v1/wpr-summary"
WPR_SUMMARY_MAX_BODY = 4096
WPR_SUMMARY_BODY_SECONDS = 5
WPR_SUMMARY_MAX_COUNTER = (1 << 63) - 1
WPR_SUMMARY_RUN_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
WPR_SUMMARY_DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
WPR_SUMMARY_UTC = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,7})?(?:Z|\+00:00)",
    re.ASCII,
)
WPR_SUMMARY_STOP_REASONS = (
    "guest-or-assignment-changed",
    "time-limit",
    "disk-reserve",
    "error",
    "completed",
    "assignment-ended",
    "opt-out",
    "cancelled",
    "context-unavailable",
)
