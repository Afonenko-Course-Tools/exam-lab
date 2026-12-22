"""Обработка одного аутентифицированного опроса ПК."""

import json
from exam_controller.contracts import clock
from exam_controller.exams.campaigns import record_campaign
from exam_controller.contracts.constants import ASSIGNMENT_FIELDS, READINESS_CLOCK_SKEW
from exam_controller.devices.registry import (
    assign_locked,
    assignment,
    assignment_boot,
    authenticated_device,
    current_assignment,
)
from exam_controller.contracts.errors import RequestError
from exam_controller.exams.assignments import auto_assign_ready_places
from exam_controller.exams.sessions import campaign_observation, read_campaign_guest
from exam_controller.contracts.validation import iso_utc
from exam_controller.devices.readiness import newer_report, observation_age, record_readiness, read_readiness


def network_phase(db, device_id, active, now):
    """Только свежий текущий Guest получает команду сетевой фазы."""
    observation = campaign_observation(
        db, device_id, read_campaign_guest(db, device_id), active, now
    )
    ready = read_readiness(db, device_id)
    if (not observation or observation["state"] != "present" or not observation["guestSessionId"]
            or not ready or not json.loads(ready["observation"])["machineReady"]):
        return None
    return {
        "phase": "work" if observation.get("networkWorkStarted") else "login",
        "bootUtc": observation["bootUtc"],
        "guestSessionId": observation["guestSessionId"],
    }


def poll(db, device_id, token, result, readiness=None, client=None, *, compatibility=None):
    db.execute("BEGIN IMMEDIATE")
    device = authenticated_device(db, device_id, token)
    now = clock.utc_now()
    active = current_assignment(db, device_id)
    # Допуск часов касается только времени пробы. Будущая загрузка не
    # подтверждает новый сеанс и не вправе отменить текущее назначение.
    boot_confirmed = (
        readiness is not None
        and readiness["bootUtc"] <= iso_utc(now)
        and observation_age(readiness["observedUtc"], now) >= -READINESS_CLOCK_SKEW
    )
    if boot_confirmed:
        db.execute(
            """INSERT INTO device_boots VALUES (?, ?, ?, ?)
            ON CONFLICT(device_id) DO UPDATE SET boot_utc=excluded.boot_utc,
                observed_utc=excluded.observed_utc, received_utc=excluded.received_utc
            WHERE (excluded.boot_utc, excluded.observed_utc) > (device_boots.boot_utc, device_boots.observed_utc)""",
            (device_id, readiness["bootUtc"], readiness["observedUtc"], iso_utc(now)),
        )
    # Подтверждение новой загрузки закрывает и неполученное старое назначение.
    if boot_confirmed and active["mode"] == "exam":
        bound = assignment_boot(db, device_id, active["revision"])
        current_boot = db.execute(
            "SELECT boot_utc FROM device_boots WHERE device_id = ?", (device_id,)
        ).fetchone()
        if current_boot and bound != current_boot["boot_utc"]:
            db.execute(
                "UPDATE lti_guest_bindings SET closed = 1 WHERE device_id = ? AND closed = 0",
                (device_id,),
            )
            active = assign_locked(db, device_id, None)
    latest_report = device["latest_report"]
    last_applied = device["last_applied"]
    if result is not None:
        assigned = db.execute(
            "SELECT revision, exam_id FROM assignments WHERE device_id = ? AND revision = ?",
            (device_id, result["revision"]),
        ).fetchone()
        if assigned is None or assignment(assigned) != {
            key: result[key] for key in ASSIGNMENT_FIELDS
        }:
            raise RequestError("unknown-assignment")
        report = json.dumps({**result, "receivedUtc": iso_utc(now)})
        if newer_report(latest_report, result, now):
            latest_report = report
        if result["outcome"] == "applied" and newer_report(last_applied, result, now):
            last_applied = report
        if (
            result["revision"] == active["revision"]
            and result["outcome"] == "overridden"
        ):
            db.execute(
                "UPDATE lti_guest_bindings SET closed = 1 WHERE device_id = ? AND revision = ? AND closed = 0",
                (device_id, result["revision"]),
            )
    db.execute(
        "UPDATE devices SET last_seen = ?, latest_report = ?, last_applied = ? WHERE device_id = ?",
        (iso_utc(now), latest_report, last_applied, device_id),
    )
    record_readiness(
        db,
        device_id,
        active,
        json.loads(latest_report) if latest_report else None,
        result,
        readiness if boot_confirmed else None,
        now,
        client=client,
    )
    command = record_campaign(db, device_id, client, result, readiness, active, now)
    auto_assign_ready_places(db, now, device_id=device_id, compatibility=compatibility)
    active = current_assignment(db, device_id)
    response = {"deviceId": device_id, **active}
    if command:
        response["alertAcknowledgement"] = command
    return response
