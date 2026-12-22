"""Окно экзамена и безопасное групповое назначение."""

import json
import math
from exam_controller.exams.campaigns import (
    confirmed_report,
    installation_status,
    is_local_cleanup,
    support_snapshot,
)
from exam_controller.contracts.constants import READINESS_TIMEOUT, SESSION_FIELDS
from exam_controller.devices.registry import (
    assign_locked,
    current_assignment,
    device_row,
)
from exam_controller.contracts.validation import parse_utc
from exam_controller.devices.readiness import elapsed_seconds, fresh_observation
from exam_controller.exams.sessions import (
    campaign_observation,
    ended_guest_matches,
    get_lti_binding,
    get_place,
    read_campaign_guest,
    same_fields,
    submission_for_place,
)


def exam_window(db, exam_id, now):
    row = db.execute(
        "SELECT * FROM exam_windows WHERE exam_id = ?", (exam_id,)
    ).fetchone()
    if row is None:
        return {
            "state": "not-started",
            "startedUtc": None,
            "endsUtc": None,
            "endedUtc": None,
            "remainingSeconds": 0,
        }
    seconds = (parse_utc(row["ends_utc"]) - now).total_seconds()
    remaining = max(0, math.ceil(seconds))
    return {
        "state": "ended" if row["ended_utc"] or seconds <= 0 else "active",
        "startedUtc": row["started_utc"],
        "endsUtc": row["ends_utc"],
        "endedUtc": row["ended_utc"],
        "remainingSeconds": 0 if row["ended_utc"] else remaining,
    }


def selected_window(db, exam_id):
    return db.execute(
        "SELECT 1 FROM selected_exam_windows WHERE exam_id = ?", (exam_id,)
    ).fetchone() is not None


def current_selected_window(db, now):
    # После закрытия допуска сохраняем контекст до возврата последнего ПК.
    row = db.execute(
        """SELECT exam_id FROM selected_exam_windows
           ORDER BY rowid DESC LIMIT 1"""
    ).fetchone()
    if row:
        exam_id = row["exam_id"]
        if exam_window(db, exam_id, now)["state"] == "active" or db.execute(
            """SELECT 1 FROM assignments a WHERE a.exam_id = ?
               AND a.revision = (SELECT MAX(revision) FROM assignments
                                 WHERE device_id = a.device_id) LIMIT 1""",
            (exam_id,),
        ).fetchone():
            return exam_id
    return None


def require_exam_window(db, exam_id, now):
    if exam_window(db, exam_id, now)["state"] != "active":
        raise ValueError("Приём новых участников закрыт: экзамен не начат или завершён")


def ready_for_assignment(db, device_id, version, now):
    device = device_row(db, device_id)
    active = current_assignment(db, device_id)
    report = confirmed_report(
        db,
        device_id,
        active,
        json.loads(device["latest_report"]) if device["latest_report"] else None,
        now,
    )
    source_normal = (
        report
        and active["mode"] == "normal"
        and report["mode"] == "normal"
        and report["outcome"] == "source-applied"
        and report["reason"] == "normal-sources-confirmed-usb-pending"
    )
    normal = report and (
        (active["mode"] == "normal" and report["outcome"] == "applied")
        or source_normal
        or is_local_cleanup(report)
    )
    boot = db.execute(
        "SELECT * FROM device_boots WHERE device_id = ?", (device_id,)
    ).fetchone()
    support = support_snapshot(db, device_id, now)
    installation = installation_status(db, device_id, version, now)
    roster = db.execute("SELECT reset_utc FROM teacher_roster WHERE id = 1").fetchone()
    visible = (
        not roster
        or roster["reset_utc"] is None
        or installation.get("completedUtc", "") > roster["reset_utc"]
    )
    return bool(
        visible
        and normal
        and boot
        and elapsed_seconds(boot["received_utc"], now) < READINESS_TIMEOUT
        and report["observedUtc"] >= boot["boot_utc"]
        and fresh_observation({"observedUtc": boot["observed_utc"]}, now)
        and support
        and support["fresh"]
        and support["revision"] == active["revision"]
        and support["console"] == "guest-absent"
        and support.get("usersSignedOut") is True
        and (
            not source_normal
            or (
                support.get("bootUtc") == boot["boot_utc"]
                and support.get("observedUtc")
                and report["observedUtc"] <= support["observedUtc"]
                and fresh_observation(support, now)
            )
        )
        and installation["status"] == "installed"
    )


def auto_assign_ready_places(db, now, *, device_id=None):
    windows = [
        row
        for row in db.execute(
            "SELECT exam_id, auto_version FROM exam_windows WHERE auto_version IS NOT NULL"
        )
        if exam_window(db, row["exam_id"], now)["state"] == "active"
    ]
    # Without a classroom/group selector, concurrent windows cannot choose a PC safely.
    if len(windows) != 1:
        return
    window = windows[0]
    devices = (
        [device_id]
        if device_id is not None
        else [row["device_id"] for row in db.execute("SELECT device_id FROM devices")]
    )
    for selected in devices:
        if current_assignment(db, selected)["mode"] != "normal":
            continue
        # Any prior assignment to this exam requires an explicit new teacher command.
        # In particular a reboot or local normal must never re-open the old exam.
        if db.execute(
            "SELECT 1 FROM assignments WHERE device_id = ? AND exam_id = ?",
            (selected, window["exam_id"]),
        ).fetchone():
            continue
        if ready_for_assignment(db, selected, window["auto_version"], now):
            assign_locked(db, selected, window["exam_id"])


def group_assign(
    db, exam_id, mode, selection, targets, now, *, automatic_lti=False, version=None
):
    devices = [
        row["device_id"]
        for row in db.execute("SELECT device_id FROM devices ORDER BY device_id")
    ]
    if selection == "*":
        selection = [
            device_id
            for device_id in devices
            if (
                ready_for_assignment(db, device_id, version, now)
                if mode == "exam"
                else current_assignment(db, device_id)["examId"] == exam_id
                or (not automatic_lti and get_place(db, device_id, exam_id) is not None)
            )
        ]
    results = []
    for device_id in selection:
        try:
            if device_id not in devices:
                raise ValueError("ПК не зарегистрирован")
            active = current_assignment(db, device_id)
            device = device_row(db, device_id)
            latest = (
                json.loads(device["latest_report"]) if device["latest_report"] else None
            )
            report = confirmed_report(db, device_id, active, latest, now)
            local_cleanup = is_local_cleanup(report)
            if (
                active["mode"] == "exam"
                and active["examId"] != exam_id
                and not (mode == "exam" and local_cleanup)
            ):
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
                    raise ValueError(
                        "Выберите подтверждённый сеанс Guest в обновлённой панели"
                    )
                if not same_fields(target, submission, SESSION_FIELDS):
                    raise ValueError(
                        "Сеанс Guest изменился или связь устарела. Обновите список"
                    )
            force = mode == "exam" and bool(local_cleanup)
            if (
                mode == "exam"
                and (active["examId"] != exam_id or force)
                and (
                    automatic_lti
                    or db.execute(
                        "SELECT 1 FROM exam_windows WHERE exam_id = ?", (exam_id,)
                    ).fetchone()
                )
            ):
                require_exam_window(db, exam_id, now)
            if (
                mode == "exam"
                and automatic_lti
                and (active["examId"] != exam_id or force)
                and not ready_for_assignment(db, device_id, version, now)
            ):
                raise ValueError(
                    "Нужны свежий подтверждённый normal, выход всех пользователей и готовая установка текущего выпуска"
                )
            assigned = assign_locked(
                db, device_id, exam_id if mode == "exam" else None, force=force
            )
            results.append(
                {
                    "deviceId": device_id,
                    "status": "pending" if assigned != active else "unchanged",
                }
            )
        except ValueError as error:
            results.append(
                {"deviceId": device_id, "status": "blocked", "reason": str(error)}
            )
    return results
