"""Валидация недоверенных сообщений и нормализация времени."""

from ipaddress import IPv4Address
import base64
from datetime import datetime
import json
from datetime import timezone
import unicodedata
from exam_controller.contracts.constants import (
    ALERT_FIELDS,
    ALERT_TARGET_FIELDS,
    IDENTIFIER,
    LTI_CERT_ID,
    LTI_UID,
    MAX_REVISION,
    OUTCOMES,
    READINESS_FIELDS,
    REASON,
    RECOVERY_CIPHERTEXT_BYTES,
    RECOVERY_KEY_ID,
    RESULT_FIELDS,
    SESSION_FIELDS,
    SSH_HOST_FINGERPRINT,
    UTC_MILLIS,
    UUID,
    VERSION,
    WPR_SUMMARY_DIGEST,
    WPR_SUMMARY_MAX_COUNTER,
    WPR_SUMMARY_RUN_ID,
    WPR_SUMMARY_STOP_REASONS,
    WPR_SUMMARY_UTC,
)
from exam_controller.contracts.errors import RequestError


def enrollment_client_allowed(addresses):
    # Only the authenticated loopback proxy may supply this canonical TCP peer.
    if len(addresses) != 1:
        return False
    try:
        address = IPv4Address(addresses[0])
    except (ValueError, TypeError):
        return False
    return str(address) == addresses[0] and address.packed[0] == 10


def valid_code(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def iso_utc(value):
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_utc(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(
        tzinfo=timezone.utc
    )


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


def valid_wpr_utc(value):
    if not valid_code(WPR_SUMMARY_UTC, value):
        return False
    try:
        datetime.fromisoformat(value[:19])
    except ValueError:
        return False
    return True


def parse_wpr_summary(payload):
    try:
        report = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_keys)
    except (ValueError, RecursionError) as error:
        raise RequestError("invalid-json") from error
    if not isinstance(report, dict) or report.keys() != {
        "schemaVersion", "deviceId", "examId", "revision", "runId", "bootUtc",
        "startedUtc", "status", "stopReason", "seconds", "etlBytes", "etlSha256",
        "eventsLost", "eventsDropped",
    }:
        raise RequestError("invalid-wpr-summary")
    if (
        type(report["schemaVersion"]) is not int
        or report["schemaVersion"] != 1
        or not valid_code(IDENTIFIER, report["deviceId"])
        or not valid_code(IDENTIFIER, report["examId"])
        or type(report["revision"]) is not int
        or not 1 <= report["revision"] <= MAX_REVISION
        or not valid_code(WPR_SUMMARY_RUN_ID, report["runId"])
        or not valid_wpr_utc(report["bootUtc"])
        or report["status"] not in ("closed", "error")
        or report["stopReason"] not in WPR_SUMMARY_STOP_REASONS
    ):
        raise RequestError("invalid-wpr-summary")
    started = report["startedUtc"]
    seconds = report["seconds"]
    size = report["etlBytes"]
    checksum = report["etlSha256"]
    if (
        (started is not None and not valid_wpr_utc(started))
        or (seconds is not None and (type(seconds) is not int or not 0 <= seconds <= 86400))
        or (size is not None and (type(size) is not int or not 1 <= size <= WPR_SUMMARY_MAX_COUNTER))
        or (checksum is not None and not valid_code(WPR_SUMMARY_DIGEST, checksum))
        or any(
            value is not None
            and (type(value) is not int or not 0 <= value <= WPR_SUMMARY_MAX_COUNTER)
            for value in (report["eventsLost"], report["eventsDropped"])
        )
        or (report["status"] == "closed" and None in (started, seconds, size, checksum))
    ):
        raise RequestError("invalid-wpr-summary")
    return report


def parse_readiness(obj, revision):
    if (
        not isinstance(obj, dict)
        or obj.keys() != READINESS_FIELDS
        or type(obj["revision"]) is not int
        or obj["revision"] != revision
        or not valid_utc(obj["bootUtc"])
        or not valid_utc(obj["observedUtc"])
        or obj["observedUtc"] < obj["bootUtc"]
        or type(obj["machineReady"]) is not bool
        or (
            obj["guestSessionId"] is not None
            and not valid_code(IDENTIFIER, obj["guestSessionId"])
        )
    ):
        raise RequestError("invalid-readiness")
    return obj


def valid_text(value, limit):
    return (
        isinstance(value, str)
        and 0 < len(value) <= limit
        and value == value.strip()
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
        or type(obj["revision"]) is not int
        or not 1 <= obj["revision"] <= MAX_REVISION
        or not valid_utc(obj["bootUtc"])
        or not valid_code(IDENTIFIER, obj["guestSessionId"])
        or not valid_code(REASON, obj["reason"])
        or not valid_utc(obj["receivedUtc"])
        or obj["receivedUtc"] < obj["bootUtc"]
        or phase not in ("received", "shown", "acknowledged")
        or (shown is not None and (not valid_utc(shown) or shown < obj["receivedUtc"]))
        or (phase == "received" and shown is not None)
        or (phase == "shown" and shown is None)
    ):
        raise RequestError("invalid-alert")
    if phase == "acknowledged":
        if (
            not valid_utc(acknowledged)
            or acknowledged < (shown or obj["receivedUtc"])
            or not valid_text(obj["acknowledgedBy"], 128)
            or (
                obj["acknowledgementId"] is not None
                and not valid_code(UUID, obj["acknowledgementId"])
            )
        ):
            raise RequestError("invalid-alert")
    elif any(
        obj[field] is not None
        for field in ("acknowledgedUtc", "acknowledgedBy", "acknowledgementId")
    ):
        raise RequestError("invalid-alert")
    return obj


GUEST_ISSUES = (
    "files-checking", "files-unverified",
    "strict-guest-not-ready", "application-unverified", "guest-browser-not-ready", "wazuh-not-running",
)


def parse_client(obj, readiness):
    required = {"installation", "guestState", "alert"}
    if not isinstance(obj, dict) or not required <= obj.keys() <= required | {
        "support", "networkPhase"
    }:
        raise RequestError("invalid-client-report")
    install = obj["installation"]
    if install is not None and (
        not isinstance(install, dict)
        or install.keys() != {"version", "completedUtc"}
        or not valid_code(VERSION, install["version"])
        or not valid_utc(install["completedUtc"])
    ):
        raise RequestError("invalid-installation-report")
    state = obj["guestState"]
    if state not in (None, "present", "absent", "unknown") or (
        state in ("present", "absent")
        and (
            readiness is None
            or (readiness["guestSessionId"] is not None) != (state == "present")
        )
    ):
        raise RequestError("invalid-guest-observation")
    if obj["alert"] is not None:
        parse_alert(obj["alert"])
    if "networkPhase" in obj and (
        obj["networkPhase"] not in ("login", "work")
        or state != "present"
        or not readiness["machineReady"]
    ):
        raise RequestError("invalid-network-phase")
    if "support" in obj:
        support = obj["support"]
        if isinstance(support, dict) and "recovery" in support:
            recovery = support["recovery"]
            if (
                readiness is not None or state is not None or obj["alert"] is not None
                or install is not None or support.get("console") != "unknown"
                or not isinstance(recovery, dict)
                or recovery.keys() != {"bootUtc", "observedUtc", "reason"}
                or recovery["reason"] not in ("previous-guest", "boot-normal-pending", "account-restart", "account-manager")
                or not valid_utc(recovery["bootUtc"]) or not valid_utc(recovery["observedUtc"])
                or recovery["bootUtc"] > recovery["observedUtc"]
            ):
                raise RequestError("invalid-recovery")
        if isinstance(support, dict) and "fileProgress" in support:
            progress = support["fileProgress"]
            if (
                support.get("guestIssue") != "files-checking"
                or not isinstance(progress, dict)
                or progress.keys() != {"stage", "done", "total", "seconds"}
                or progress["stage"] not in ("scan", "apply", "verify", "retry", "rollback")
                or any(type(progress[k]) is not int or not 0 <= progress[k] <= 2**40
                       for k in ("done", "total", "seconds"))
                or (progress["stage"] == "scan" and progress["total"])
                or (progress["stage"] in ("apply", "rollback") and progress["done"] > progress["total"])
            ):
                raise RequestError("invalid-file-progress")
        status_fields = {"computerName", "autoLogon", "console"}
        if (
            not isinstance(support, dict)
            or not status_fields
            <= support.keys()
            <= status_fields | {"sshFingerprint", "adminName", "usersSignedOut", "guestIssue", "fileProgress", "recovery"}
            or (
                "guestIssue" in support and (
                    support["guestIssue"] not in GUEST_ISSUES
                    or support["console"] != "guest-present"
                    or state not in (None, "unknown")
                    or readiness is None or readiness["machineReady"] or readiness["guestSessionId"] is not None
                )
            )
            or not valid_code(IDENTIFIER, support["computerName"])
            or support["autoLogon"]
            not in ("enabled", "disabled", "not-configured", "unknown")
            or support["console"] not in ("guest-present", "guest-absent", "unknown")
            or (
                state in ("present", "absent")
                and support["console"] != f"guest-{state}"
            )
            or (
                "sshFingerprint" in support
                and not valid_code(SSH_HOST_FINGERPRINT, support["sshFingerprint"])
            )
            or ("adminName" in support and not valid_text(support["adminName"], 64))
            or (
                "usersSignedOut" in support
                and type(support["usersSignedOut"]) is not bool
            )
        ):
            raise RequestError("invalid-support-report")
    return obj


def parse_poll(payload):
    try:
        obj = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_keys)
    except (ValueError, RecursionError) as error:
        raise RequestError("invalid-json") from error
    if not isinstance(obj, dict) or not {"deviceId", "result"} <= obj.keys() <= {
        "deviceId",
        "result",
        "readiness",
        "client",
    }:
        raise RequestError("invalid-request")
    device_id = obj["deviceId"]
    if not valid_code(IDENTIFIER, device_id):
        raise RequestError("invalid-device-id")
    result = obj["result"]
    if result is None:
        if "readiness" in obj:
            raise RequestError("invalid-readiness")
        return (
            device_id,
            result,
            None,
            parse_client(obj["client"], None) if "client" in obj else None,
        )
    if isinstance(obj.get("client"), dict) and isinstance(obj["client"].get("support"), dict) and "recovery" in obj["client"]["support"]:
        raise RequestError("invalid-recovery")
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
        type(revision) is not int
        or not 1 <= revision <= MAX_REVISION
        or mode not in ("normal", "exam")
        or (
            exam_id is not None
            if mode == "normal"
            else not valid_code(IDENTIFIER, exam_id)
        )
        or outcome not in OUTCOMES
        or (outcome == "overridden" and mode != "exam")
        or (
            reason is not None
            if outcome == "applied"
            else not valid_code(REASON, reason)
        )
        or type(ready) is not bool
        or (mode == "exam" and outcome == "applied" and not ready)
        or (outcome != "applied" and ready)
        or not valid_utc(observed)
    ):
        raise RequestError("invalid-result")
    readiness = (
        parse_readiness(obj["readiness"], revision) if "readiness" in obj else None
    )
    return (
        device_id,
        result,
        readiness,
        parse_client(obj["client"], readiness) if "client" in obj else None,
    )


def parse_guest_certificate_request(body):
    try:
        value = json.loads(body.decode("utf-8"), object_pairs_hook=unique_keys)
    except (ValueError, RecursionError):
        raise RequestError("invalid-json") from None
    if (
        not isinstance(value, dict)
        or value.keys() != {"deviceId", "examId", "csr", *SESSION_FIELDS}
        or not valid_code(IDENTIFIER, value["deviceId"])
        or not valid_code(IDENTIFIER, value["examId"])
        or not isinstance(value["csr"], str)
        or not value["csr"].isascii()
    ):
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
    if (
        not isinstance(value, dict)
        or value.keys() != {"deviceId", "keyId", "encrypted"}
        or not valid_code(IDENTIFIER, value["deviceId"])
        or not valid_code(RECOVERY_KEY_ID, value["keyId"])
        or not isinstance(value["encrypted"], str)
    ):
        raise RequestError("invalid-recovery-key-request")
    try:
        ciphertext = base64.b64decode(value["encrypted"], validate=True)
    except ValueError:
        raise RequestError("invalid-recovery-ciphertext") from None
    if (
        len(ciphertext) != RECOVERY_CIPHERTEXT_BYTES
        or base64.b64encode(ciphertext).decode("ascii") != value["encrypted"]
    ):
        raise RequestError("invalid-recovery-ciphertext")
    return value["deviceId"], value["keyId"], ciphertext


def valid_lti_payload(payload):
    return (
        isinstance(payload, dict)
        and payload.keys() == {"examId", "certId", "uid", "student"}
        and valid_code(IDENTIFIER, payload["examId"])
        and valid_code(LTI_CERT_ID, payload["certId"])
        and valid_code(LTI_UID, payload["uid"])
        and valid_text(payload["student"], 256)
    )


def valid_session_target(target, *, alert=False):
    fields = ALERT_TARGET_FIELDS if alert else SESSION_FIELDS
    return (
        isinstance(target, dict)
        and target.keys() == set(fields)
        and type(target["revision"]) is int
        and 1 <= target["revision"] <= MAX_REVISION
        and valid_utc(target["bootUtc"])
        and valid_code(IDENTIFIER, target["guestSessionId"])
        and (not alert or valid_code(UUID, target["alertId"]))
    )
