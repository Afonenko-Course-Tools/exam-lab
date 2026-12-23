"""Свежесть наблюдений и подтверждение готовности Guest."""

import json
from exam_controller.contracts import clock
from exam_controller.contracts.constants import (
    READINESS_CLOCK_SKEW,
    READINESS_TIMEOUT,
    RESULT_FIELDS,
)
from exam_controller.devices.registry import assignment_boot, current_assignment, device_row
from exam_controller.contracts.validation import iso_utc, parse_utc


def observation_age(observed_utc, now):
    return (now - parse_utc(observed_utc)).total_seconds()


def newer_report(previous_json, result, now):
    if (
        result["outcome"] != "overridden"
        and observation_age(result["observedUtc"], now) < -READINESS_CLOCK_SKEW
    ):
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
    if (
        previous["outcome"] != "overridden"
        and observation_age(previous["observedUtc"], now) < -READINESS_CLOCK_SKEW
    ):
        return True
    return result["observedUtc"] > previous["observedUtc"]


def machine_report_matches(report, active):
    return (
        report is not None
        and active["mode"] == "exam"
        and report["revision"] == active["revision"]
        and (
            report["outcome"] == "applied"
            or (
                report["outcome"] == "source-applied"
                and report["reason"] == "machine-policies-only"
            )
        )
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
    return db.execute(
        "SELECT * FROM device_readiness WHERE device_id = ?", (device_id,)
    ).fetchone()


def record_readiness(db, device_id, active, latest_report, result, readiness, now, *, client=None):
    row = read_readiness(db, device_id)
    previous = json.loads(row["observation"]) if row else None
    if (
        readiness is None
        or readiness["revision"] != active["revision"]
        or not fresh_observation(readiness, now)
        or (
            previous
            and previous["revision"] == readiness["revision"]
            and (readiness["bootUtc"], readiness["observedUtc"])
            <= (previous["bootUtc"], previous["observedUtc"])
        )
    ):
        if (
            previous
            and previous["machineReady"]
            and not observation_matches_report(previous, latest_report, active)
        ):
            previous["machineReady"] = False
            db.execute(
                "UPDATE device_readiness SET observation = ?, guest_confirmed = 0 WHERE device_id = ?",
                (json.dumps(previous), device_id),
            )
        return

    machine_ready = (
        readiness["machineReady"]
        and machine_report_matches(latest_report, active)
        and all(latest_report[key] == result[key] for key in RESULT_FIELDS)
        and readiness["bootUtc"] <= result["observedUtc"] <= readiness["observedUtc"]
    )
    received = iso_utc(now)
    observation = {
        **readiness,
        "machineReady": machine_ready,
        "receivedUtc": received,
        "proofObservedUtc": result["observedUtc"] if machine_ready else None,
    }
    # Сохраняем только код из того же принятого опроса. Новый опрос
    # не наследует неполадки предыдущего Guest даже при той же ревизии.
    support = client.get("support") if client else None
    if (
        support and support["console"] == "guest-present"
        and client["guestState"] in (None, "unknown")
        and not readiness["machineReady"] and readiness["guestSessionId"] is None
        and machine_report_matches(result, active) and machine_report_matches(latest_report, active)
        and assignment_boot(db, device_id, active["revision"]) == readiness["bootUtc"]
    ):
        observation["guestIssue"] = support.get("guestIssue", "guest-unconfirmed")
        if "fileProgress" in support:
            observation["fileProgress"] = support["fileProgress"]
    machine_confirmation = row["last_machine_confirmation"] if row else None
    if machine_ready:
        machine_confirmation = json.dumps(
            {
                "revision": readiness["revision"],
                "bootUtc": readiness["bootUtc"],
                "observedUtc": readiness["observedUtc"],
                "receivedUtc": received,
            }
        )
    # Согласие преподавателя действует только при непрерывном наблюдении того же сеанса.
    guest_confirmed = bool(
        machine_ready
        and row
        and row["guest_confirmed"]
        and previous["machineReady"]
        and all(
            previous[key] == readiness[key]
            for key in ("revision", "bootUtc", "guestSessionId")
        )
        and fresh_observation(previous, now)
    )
    db.execute(
        """INSERT INTO device_readiness (device_id, observation, last_machine_confirmation, guest_confirmed)
           VALUES (?, ?, ?, ?)
           ON CONFLICT (device_id) DO UPDATE SET observation = excluded.observation,
               last_machine_confirmation = excluded.last_machine_confirmation, guest_confirmed = excluded.guest_confirmed""",
        (device_id, json.dumps(observation), machine_confirmation, guest_confirmed),
    )
    return True


def readiness_status(row, active, latest_report, now, stale_after, last_seen):
    observation = json.loads(row["observation"]) if row else None
    current = (
        observation
        if observation and observation["revision"] == active["revision"]
        else None
    )
    fresh = current and fresh_observation(current, now, min(stale_after, READINESS_TIMEOUT))
    machine_ready = bool(
        fresh and current["machineReady"] and observation_matches_report(current, latest_report, active)
    )
    progress = current.get("fileProgress") if current and current["receivedUtc"] == last_seen else None
    return {
        **({"fileProgress": {**progress, "stale": not fresh, "age": elapsed_seconds(last_seen, now)}} if progress else {}),
        "guestIssue": current.get("guestIssue") if (
            fresh and current["receivedUtc"] == last_seen and machine_report_matches(latest_report, active)
        ) else None,
        "machineReady": machine_ready,
        "guestReady": machine_ready and bool(row["guest_confirmed"]),
        "bootUtc": current["bootUtc"] if current else None,
        "guestSessionId": current["guestSessionId"] if current else None,
        "lastObservationUtc": current["receivedUtc"] if current else None,
        "lastMachineConfirmation": json.loads(row["last_machine_confirmation"])
        if row and row["last_machine_confirmation"]
        else None,
        "lastGuestConfirmation": json.loads(row["last_guest_confirmation"])
        if row and row["last_guest_confirmation"]
        else None,
    }


def device_status(db, device, now, stale_after):
    device_id = device["device_id"]
    last_seen = device["last_seen"]
    age = elapsed_seconds(last_seen, now) if last_seen else None
    active = current_assignment(db, device_id)
    latest_report = (
        json.loads(device["latest_report"]) if device["latest_report"] else None
    )
    return {
        "deviceId": device_id,
        "assignment": active,
        "latestReport": latest_report,
        "lastApplied": json.loads(device["last_applied"])
        if device["last_applied"]
        else None,
        "lastSeenUtc": last_seen,
        "connection": "never"
        if age is None
        else ("fresh" if age < stale_after else "stale"),
        "connectionAgeSeconds": age,
        "readiness": readiness_status(
            read_readiness(db, device_id), active, latest_report, now, stale_after, last_seen
        ),
    }


def status(db, device_id, stale_after):
    db.execute("BEGIN")
    device = device_row(db, device_id)
    if device is None:
        raise ValueError("Устройство не зарегистрировано")
    return device_status(db, device, clock.utc_now(), stale_after)


# Только подсказка для панели. Не меняет свежесть связи и условий допуска.
PREPARATION_DISPLAY_SECONDS = 120


def preparation_pending(db, snapshot):
    active = snapshot["assignment"]
    age = snapshot["connectionAgeSeconds"]
    latest = snapshot["latestReport"]
    if (
        active["mode"] != "exam" or age is None or age >= PREPARATION_DISPLAY_SECONDS
        or not latest or latest["revision"] >= active["revision"]
        or latest["outcome"] in ("blocked", "error")
        or snapshot["readiness"]["bootUtc"] is not None
    ):
        return False
    # Последний опрос подтвердил загрузку, к которой привязана команда.
    # Получение команды клиентом до первого ответа не гарантировано.
    return db.execute(
        """SELECT 1 FROM assignment_boots a
           JOIN device_boots b USING (device_id, boot_utc)
           JOIN device_campaign c USING (device_id)
           WHERE a.device_id = ? AND a.revision = ? AND b.received_utc = ?
             AND c.report_seen = b.received_utc
             AND json_extract(c.report_observation, '$.revision') < a.revision
             AND json_extract(c.report_observation, '$.outcome') NOT IN ('blocked', 'error')
             AND NOT EXISTS (
                 SELECT 1 FROM device_alerts d WHERE d.device_id = a.device_id
                 AND json_extract(d.report, '$.revision') = a.revision
             )""",
        (snapshot["deviceId"], active["revision"], snapshot["lastSeenUtc"]),
    ).fetchone() is not None


def readiness_snapshots(db, now):
    db.execute("BEGIN")
    snapshots = []
    for device in db.execute("SELECT * FROM devices ORDER BY device_id"):
        snapshot = device_status(db, device, now, READINESS_TIMEOUT)
        snapshot["preparationPending"] = preparation_pending(db, snapshot)
        snapshots.append(snapshot)
    return snapshots


def confirm_guest(db, device_id, revision, boot_utc, guest_session_id):
    db.execute("BEGIN IMMEDIATE")
    return confirm_guest_locked(db, device_id, revision, boot_utc, guest_session_id)


def confirm_guest_locked(db, device_id, revision, boot_utc, guest_session_id):
    device = device_row(db, device_id)
    if device is None:
        raise ValueError("Устройство не зарегистрировано")
    now = clock.utc_now()
    snapshot = device_status(db, device, now, READINESS_TIMEOUT)
    readiness = snapshot["readiness"]
    if (
        guest_session_id is None
        or not readiness["machineReady"]
        or snapshot["assignment"]["revision"] != revision
        or readiness["bootUtc"] != boot_utc
        or readiness["guestSessionId"] != guest_session_id
    ):
        raise ValueError("Сверьте готовность машины, ревизию и текущий сеанс Guest")
    confirmation = {
        "revision": revision,
        "bootUtc": boot_utc,
        "guestSessionId": guest_session_id,
        "confirmedUtc": iso_utc(now),
    }
    db.execute(
        "UPDATE device_readiness SET last_guest_confirmation = ?, guest_confirmed = 1 WHERE device_id = ?",
        (json.dumps(confirmation), device_id),
    )
    return confirmation
