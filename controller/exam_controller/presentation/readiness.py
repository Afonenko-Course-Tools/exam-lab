"""Представления готовности и сводка преподавателя."""

from html import escape
from string import Template
from exam_controller.resources import read_resource
from exam_controller.contracts import clock
from exam_controller.exams.alerts import display_alert
from exam_controller.exams.campaigns import (
    confirmed_report,
    support_snapshot,
    installation_status,
    is_local_cleanup,
)
from exam_controller.contracts.constants import READINESS_TIMEOUT, SESSION_FIELDS
from exam_controller.exams.assignments import exam_window, exam_admission, recovery_block
from exam_controller.exams.route import ACK_SECONDS
from exam_controller.contracts.validation import iso_utc, parse_utc
from exam_controller.devices.readiness import device_status, preparation_pending, readiness_snapshots
from exam_controller.exams.sessions import (
    campaign_observation,
    get_lti_binding,
    get_place,
    read_campaign_guest,
    exit_target,
    verified_lti,
    network_work_acknowledged,
    network_phase_acknowledged,
)


GUEST_ISSUE_LABELS = {
    "files-checking": "Проверка файлов. Дождитесь завершения",
    "files-unverified": "Ограничения доступа к файлам не подтверждены",
    "strict-guest-not-ready": "Защита Guest не подтверждена",
    "application-unverified": "В Guest обнаружено непроверенное приложение",
    "guest-browser-not-ready": "Браузер Guest не готов",
    "wazuh-not-running": "Служба Wazuh не запущена",
    "guest-unconfirmed": "Состояние Guest не подтверждено",
}


def readiness_table(db):
    rows = [
        (
            "ПК",
            "Назначение",
            "Ревизия",
            "Связь",
            "Можно входить",
            "Можно начинать",
            "Загрузка UTC",
            "Guest",
            "Машинная сверка UTC",
            "Проверка Guest UTC",
        )
    ]
    connection = {"never": "не было", "fresh": "есть", "stale": "устарела"}
    for snapshot in readiness_snapshots(db, clock.utc_now()):
        readiness = snapshot["readiness"]
        machine = readiness["lastMachineConfirmation"]
        guest = readiness["lastGuestConfirmation"]
        active = snapshot["assignment"]
        rows.append(
            (
                snapshot["deviceId"],
                active["examId"] or active["mode"],
                str(active["revision"]),
                "Ждём ответ ПК" if snapshot.get("preparationPending") else connection[snapshot["connection"]],
                "да" if readiness["machineReady"] else "нет",
                "да" if readiness["guestReady"] else "нет",
                readiness["bootUtc"] or "—",
                readiness["guestSessionId"] or "—",
                machine["receivedUtc"] if machine else "—",
                guest["confirmedUtc"] if guest else "—",
            )
        )
    widths = [max(map(len, column)) for column in zip(*rows)]
    return "\n".join(
        "  ".join(value.ljust(width) for value, width in zip(row, widths)).rstrip()
        for row in rows
    )


def readiness_html(snapshots, now):
    headings = (
        "ПК",
        "Назначение",
        "Ревизия",
        "Связь",
        "Можно входить",
        "Можно начинать",
        "Последний опрос UTC",
        "Последняя машинная сверка UTC",
        "Последняя проверка Guest UTC",
    )
    headers = "".join(f'<th scope="col">{escape(label)}</th>' for label in headings)
    connection = {"never": "Опросов ещё не было", "fresh": "Есть", "stale": "Нет связи"}
    rows = []
    for snapshot in snapshots:
        active = snapshot["assignment"]
        readiness = snapshot["readiness"]
        machine = readiness["lastMachineConfirmation"]
        guest = readiness["lastGuestConfirmation"]
        issue = GUEST_ISSUE_LABELS.get(readiness.get("guestIssue"))
        values = (
            active["examId"] or "Обычный режим",
            str(active["revision"]),
            "Ждём ответ ПК" if snapshot.get("preparationPending") else connection[snapshot["connection"]],
            f"Нет · {issue}" if issue else ("Да" if readiness["machineReady"] else "Нет"),
            "Да" if readiness["guestReady"] else "Нет",
            snapshot["lastSeenUtc"] or "—",
            machine["receivedUtc"] if machine else "—",
            guest["confirmedUtc"] if guest else "—",
        )
        cells = "".join(f"<td>{escape(value)}</td>" for value in values)
        phase = readiness.get("guestIssue")
        style = f' class="{phase}"' if phase in ("files-checking", "files-unverified") else ""
        rows.append(
            f'<tr{style}><th scope="row">{escape(snapshot["deviceId"])}</th>{cells}</tr>'
        )
    table = (
        "".join(rows)
        or f'<tr><td colspan="{len(headings)}">Нет зарегистрированных ПК</td></tr>'
    )
    return Template(read_resource("presentation/templates/readiness.html")).substitute(
        updated=escape(iso_utc(now)), headers=headers, table=table
    )


def teacher_snapshot(
    db, device, exam_id, version, now, details=False, *, automatic_lti=False,
    compatibility=None, admission_block=None,
):
    device_id = device["device_id"]
    snapshot = device_status(db, device, now, READINESS_TIMEOUT)
    active = snapshot["assignment"]
    place = None if automatic_lti else get_place(db, device_id, exam_id)
    intended_exam = active["examId"] == exam_id
    saved = read_campaign_guest(db, device_id)
    observation = (
        campaign_observation(db, device_id, saved, active, now)
        if intended_exam
        else None
    )
    last_exit = (
        saved.get("lastGuestExit") if saved and saved.get("examId") == exam_id else None
    )
    if automatic_lti and last_exit and last_exit["source"] != "lti":
        last_exit = None
    binding = (
        get_lti_binding(db, saved) if saved and saved.get("examId") == exam_id else None
    )
    alert_rows = db.execute(
        "SELECT * FROM device_alerts WHERE device_id = ? ORDER BY rowid DESC LIMIT ?",
        (device_id, 10 if details else 1),
    ).fetchall()
    if (
        observation
        and observation["alertId"]
        and (not alert_rows or alert_rows[0]["alert_id"] != observation["alertId"])
    ):
        row = db.execute(
            "SELECT * FROM device_alerts WHERE device_id = ? AND alert_id = ?",
            (device_id, observation["alertId"]),
        ).fetchone()
        if row:
            alert_rows = [row] + [
                historical
                for historical in alert_rows
                if historical["alert_id"] != row["alert_id"]
            ]
    alerts = [display_alert(row, observation, now) for row in alert_rows]
    report = confirmed_report(db, device_id, active, snapshot["latestReport"], now)
    session_student = None
    if observation and observation["state"] == "present":
        if binding is None and not automatic_lti:
            session_student = observation.get("confirmedStudent")
        elif verified_lti(binding) and not binding["closed"] and snapshot["readiness"]["machineReady"]:
            session_student = binding["student"]
    normal_target = exit_target(db, device_id, active, now) if intended_exam and not is_local_cleanup(report) else None
    report_status = "pending"
    if snapshot["connection"] != "fresh":
        report_status = "offline"
    elif report:
        report_status = report["outcome"]
    network_pending = bool(observation and observation["state"] != "absent" and observation.get("networkWorkStarted")
        and not network_work_acknowledged(db, device_id, observation, now))
    login_pending = bool(observation and observation["state"] == "present"
        and not observation.get("networkWorkStarted")
        and not network_phase_acknowledged(db, device_id, observation, now, "login"))
    guest_ready = bool(
        intended_exam
        and not network_pending
        and (
            place
            if binding is None
            else verified_lti(binding) and not binding["closed"]
        )
        and observation
        and observation["state"] == "present"
        and snapshot["readiness"]["guestReady"]
    )
    summary = {
        "deviceId": device_id,
        "student": place["student"] if place else None,
        "sessionStudent": session_student,
        "sessionStudentSource": ("lti" if binding else "manual")
        if session_student
        else None,
        "sessionIdentityStatus": binding["state"]
        if binding and observation and observation["state"] == "present"
        else None,
        "installation": installation_status(db, device_id, version, now, compatibility),
        "examAdmission": recovery_block(support_snapshot(db, device_id, now)) or admission_block or exam_admission(
            db, device_id, active, report, exam_id, version, now, automatic_lti, compatibility,
            preview=True,
        ),
        "connection": snapshot["connection"],
        "connectionAgeSeconds": snapshot["connectionAgeSeconds"],
        "preparationPending": intended_exam and preparation_pending(db, snapshot),
        "examId": active["examId"],
        "assignedMode": active["mode"],
        "reportStatus": report_status,
        "reportReason": report["reason"] if report else None,
        "machineReady": intended_exam and snapshot["readiness"]["machineReady"],
        "guestReady": guest_ready,
        "networkPhasePending": network_pending,
        "networkLoginPending": login_pending,
        "admissionsOpen": exam_window(db, exam_id, now)["state"] == "active"
        if automatic_lti
        or db.execute(
            "SELECT 1 FROM exam_windows WHERE exam_id = ?", (exam_id,)
        ).fetchone()
        else True,
        "guestState": observation["state"] if observation else None,
        "guestIssue": snapshot["readiness"]["guestIssue"] if observation and observation["state"] == "unknown" else None,
        "lastGuestExit": last_exit,
        "normalTarget": normal_target,
        "canReturnToNormal": bool(
            intended_exam and (is_local_cleanup(report) or normal_target)
        ),
        "alert": {key: alerts[0][key] for key in ("current", "status", "reason")}
        if alerts
        else None,
    }
    if (admission_block and admission_block["code"] == "route-blocked" and intended_exam
            and observation and not observation.get("networkWorkStarted") and summary["admissionsOpen"]):
        summary["routeIssue"] = admission_block["reason"]
    if observation and observation.get("routeIssue"):
        summary["routeIssue"] = observation["routeIssue"]
    if network_pending and observation.get("networkRequestedUtc"):
        seconds = (now - parse_utc(observation["networkRequestedUtc"])).total_seconds()
        summary["networkAckOverdue"] = seconds >= ACK_SECONDS
    if intended_exam and "fileProgress" in snapshot["readiness"]:
        summary["fileProgress"] = snapshot["readiness"]["fileProgress"]
    if details:
        if automatic_lti:
            snapshot["readiness"]["guestReady"] = guest_ready
        summary.update(
            {
                "device": snapshot,
                "alerts": alerts,
                "guestObservation": {
                    key: observation[key]
                    for key in (
                        *SESSION_FIELDS,
                        "observedUtc",
                        "receivedUtc",
                        "state",
                        "alertId",
                        "lastGuestSessionId",
                    )
                }
                if observation
                else None,
            }
        )
    return summary
