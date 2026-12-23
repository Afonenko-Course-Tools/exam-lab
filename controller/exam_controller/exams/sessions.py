"""Связь места, загрузки, сеанса Guest и студента LTI."""

import json
from exam_controller.contracts.constants import READINESS_TIMEOUT, SESSION_FIELDS
from exam_controller.devices.registry import assignment_boot, current_assignment, device_row
from exam_controller.devices.readiness import (
    device_status,
    fresh_observation,
    read_readiness,
)


def same_fields(left, right, fields):
    return all(left[key] == right[key] for key in fields)


def matches_alert_session(alert, observation):
    return observation["state"] == "present" and same_fields(
        alert, observation, SESSION_FIELDS
    )


def get_place(db, device_id, exam_id):
    return db.execute(
        "SELECT * FROM exam_places WHERE exam_id = ? AND device_id = ?",
        (exam_id, device_id),
    ).fetchone()


def read_campaign_guest(db, device_id):
    row = db.execute(
        "SELECT guest_observation FROM device_campaign WHERE device_id = ?",
        (device_id,),
    ).fetchone()
    return (
        json.loads(row["guest_observation"])
        if row and row["guest_observation"]
        else None
    )


def campaign_observation(db, device_id, saved, active, now):
    readiness_row = read_readiness(db, device_id)
    latest = json.loads(readiness_row["observation"]) if readiness_row else None
    if (
        saved
        and latest
        and active["mode"] == "exam"
        and saved["revision"] == active["revision"]
        and same_fields(saved, latest, (*SESSION_FIELDS, "observedUtc"))
        and fresh_observation(saved, now)
    ):
        return saved
    return None


def ended_guest_matches(observation, target):
    return bool(
        target
        and observation
        and observation["state"] == "absent"
        and same_fields(target, observation, ("revision", "bootUtc"))
        and target["guestSessionId"] == observation["lastGuestSessionId"]
    )


def network_phase_acknowledged(db, device_id, observation, now, phase):
    """Свежий ActiveStore readback того же назначения, загрузки и Guest."""
    active = current_assignment(db, device_id)
    current = campaign_observation(db, device_id, observation, active, now)
    row = read_readiness(db, device_id)
    latest = json.loads(row["observation"]) if row else None
    return bool(
        current
        and current["examId"] == active["examId"]
        and current["state"] == "present"
        and current["guestSessionId"]
        and current.get("networkPhase") == phase
        and latest and latest["machineReady"]
    )


def network_work_acknowledged(db, device_id, observation, now):
    return network_phase_acknowledged(db, device_id, observation, now, "work")


def get_lti_binding(db, observation):
    cert_id = observation.get("ltiCertId") if observation else None
    if cert_id:
        return db.execute(
            "SELECT * FROM lti_guest_bindings WHERE cert_id = ?", (cert_id,)
        ).fetchone()
    return None


def verified_lti(binding):
    return binding is not None and binding["state"] == "verified"


def verified_absence(db, device_id, active, now):
    """Только последнее подтверждение текущей загрузки и назначения."""
    observation = campaign_observation(
        db, device_id, read_campaign_guest(db, device_id), active, now
    )
    if not observation or observation["state"] != "absent" or observation["examId"] != active["examId"]:
        return None
    device = device_row(db, device_id)
    if (device["last_seen"] != observation["receivedUtc"]
            or assignment_boot(db, device_id, active["revision"]) != observation["bootUtc"]
            or not device_status(db, device, now, READINESS_TIMEOUT)["readiness"]["machineReady"]):
        return None
    return observation


def exit_target(db, device_id, active, now):
    observation = verified_absence(db, device_id, active, now)
    if observation and observation["lastGuestSessionId"]:
        return {"revision": observation["revision"], "bootUtc": observation["bootUtc"],
                "guestSessionId": observation["lastGuestSessionId"]}
    return None


def selected_guest(db, device, exam_id, target, now):
    device_id = device["device_id"]
    active = current_assignment(db, device_id)
    observation = campaign_observation(
        db, device_id, read_campaign_guest(db, device_id), active, now
    )
    if (
        active["examId"] != exam_id
        or not observation
        or observation["state"] != "present"
        or not same_fields(target, observation, SESSION_FIELDS)
    ):
        raise ValueError("Сеанс Guest изменился или связь устарела. Обновите список")
    return observation


def selected_lti_guest(db, device_id, exam_id, target, now):
    device = device_row(db, device_id)
    if device is None:
        raise ValueError("ПК не зарегистрирован")
    observation = selected_guest(db, device, exam_id, target, now)
    if not device_status(db, device, now, READINESS_TIMEOUT)["readiness"][
        "machineReady"
    ]:
        raise ValueError("Машинная готовность для текущего Guest не подтверждена")
    return observation


def lti_binding_target(binding):
    return {
        "revision": binding["revision"],
        "bootUtc": binding["boot_utc"],
        "guestSessionId": binding["guest_session_id"],
    }
