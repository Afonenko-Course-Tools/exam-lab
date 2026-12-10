"""Состояния тревоги и адресное подтверждение владельцем."""

import json
import pwd
from datetime import timedelta
from uuid import uuid4
from exam_controller.contracts.constants import (
    ALERT_ACK_TIMEOUT,
    ALERT_TARGET_FIELDS,
    IDENTIFIER,
    READINESS_CLOCK_SKEW,
    READINESS_TIMEOUT,
)
from exam_controller.contracts.validation import iso_utc, parse_utc, valid_code
from exam_controller.devices.readiness import device_status, observation_age
from exam_controller.exams.sessions import (
    matches_alert_session,
    same_fields,
    selected_guest,
)


def record_alert(db, device_id, report, observation):
    alert_id = report["alertId"]
    row = db.execute(
        "SELECT * FROM device_alerts WHERE device_id = ? AND alert_id = ?",
        (device_id, alert_id),
    ).fetchone()
    if row is None:
        if (
            not observation
            or not matches_alert_session(report, observation)
            or report["acknowledgementId"] is not None
        ):
            return None
        db.execute(
            "INSERT INTO device_alerts (device_id, alert_id, report) VALUES (?, ?, ?)",
            (device_id, alert_id, json.dumps(report)),
        )
        return report

    previous = json.loads(row["report"])
    if not same_fields(
        previous, report, (*ALERT_TARGET_FIELDS, "receivedUtc", "reason")
    ):
        return None
    if previous["phase"] == "acknowledged":
        return previous
    if previous["shownUtc"] is not None and report["shownUtc"] != previous["shownUtc"]:
        return previous
    acknowledgement_id = report["acknowledgementId"]
    if acknowledgement_id is not None:
        command = json.loads(row["acknowledgement"]) if row["acknowledgement"] else None
        if (
            command is None
            or acknowledgement_id != command["acknowledgementId"]
            or report["acknowledgedBy"] != command["owner"]
            or observation_age(
                report["acknowledgedUtc"], parse_utc(command["requestedUtc"])
            )
            > READINESS_CLOCK_SKEW
            or report["acknowledgedUtc"] > command["expiresUtc"]
        ):
            return None
    elif not observation or not matches_alert_session(report, observation):
        # A local receipt for an already-known alert still describes the original Guest.
        if report["phase"] != "acknowledged":
            return None
    db.execute(
        "UPDATE device_alerts SET report = ? WHERE device_id = ? AND alert_id = ?",
        (json.dumps(report), device_id, alert_id),
    )
    return report


def display_alert(row, observation, now):
    report = json.loads(row["report"])
    command = json.loads(row["acknowledgement"]) if row["acknowledgement"] else None
    current = bool(
        observation
        and observation["alertId"] == report["alertId"]
        and matches_alert_session(report, observation)
    )
    status = report["phase"]
    if status != "acknowledged" and command:
        status = (
            "session-ended"
            if row["cancelled"]
            else ("expired" if command["expiresUtc"] <= iso_utc(now) else "requested")
        )
    return {
        **report,
        "current": current,
        "status": status,
        "acknowledgement": command,
        "requestedByUid": row["acknowledged_uid"],
    }


def request_acknowledgement(db, device, exam_id, target, uid, now):
    device_id = device["device_id"]
    observation = selected_guest(db, device, exam_id, target, now)
    snapshot = device_status(db, device, now, READINESS_TIMEOUT)
    if (
        not snapshot["readiness"]["machineReady"]
        or observation["alertId"] != target["alertId"]
    ):
        raise ValueError("Эта тревога больше не актуальна")
    row = db.execute(
        "SELECT * FROM device_alerts WHERE device_id = ? AND alert_id = ?",
        (device_id, target["alertId"]),
    ).fetchone()
    if row is None:
        raise ValueError("Тревога не найдена")
    report = json.loads(row["report"])
    if (
        not same_fields(report, target, ALERT_TARGET_FIELDS)
        or row["acknowledgement"]
        or report["phase"] == "acknowledged"
    ):
        raise ValueError("Для этой тревоги снятие уже запрошено или подтверждено")
    owner = pwd.getpwuid(uid).pw_name
    if not valid_code(IDENTIFIER, owner):
        raise ValueError("Недопустимое имя учётной записи владельца")
    command = {
        **target,
        "owner": owner,
        "acknowledgementId": str(uuid4()),
        "requestedUtc": iso_utc(now),
        "expiresUtc": iso_utc(now + timedelta(seconds=ALERT_ACK_TIMEOUT)),
    }
    db.execute(
        "UPDATE device_alerts SET acknowledgement = ?, acknowledged_uid = ? WHERE device_id = ? AND alert_id = ?",
        (json.dumps(command), uid, device_id, target["alertId"]),
    )
    return command
