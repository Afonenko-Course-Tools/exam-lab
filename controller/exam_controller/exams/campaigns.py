"""Состояние места и наблюдения экзаменационной кампании."""

import json
from exam_controller.exams.alerts import record_alert
from exam_controller.contracts.constants import (
    READINESS_CLOCK_SKEW,
    READINESS_TIMEOUT,
    RESULT_FIELDS,
    SESSION_FIELDS,
)
from exam_controller.devices.registry import current_assignment, device_row
from exam_controller.contracts.validation import iso_utc
from exam_controller.devices.readiness import (
    elapsed_seconds,
    fresh_observation,
    observation_age,
    read_readiness,
)
from exam_controller.exams.sessions import (
    ended_guest_matches,
    get_lti_binding,
    matches_alert_session,
    read_campaign_guest,
    same_fields,
    verified_lti,
)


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
        scoped = {
            **support,
            "revision": result["revision"] if result is not None else None,
        }
        # Код отказа публикуем только вместе с принятым наблюдением.
        scoped.pop("guestIssue", None)
        scoped.pop("fileProgress", None)
        if readiness is not None:
            scoped["bootUtc"] = readiness["bootUtc"]
            scoped["observedUtc"] = readiness["observedUtc"]
        db.execute(
            """INSERT INTO device_support (device_id, snapshot, received_utc) VALUES (?, ?, ?)
               ON CONFLICT (device_id) DO UPDATE SET snapshot = excluded.snapshot, received_utc = excluded.received_utc""",
            (device_id, json.dumps(scoped), now_utc),
        )
    else:
        db.execute("DELETE FROM device_support WHERE device_id = ?", (device_id,))
    if support and support.get("recovery"):
        # Сохранить принадлежность списку после сброса. Не освежать квитанцию.
        db.execute("UPDATE device_campaign SET installation_seen = NULL WHERE device_id = ?", (device_id,))
        return None
    if client is None:
        return None
    install = client["installation"]
    if (
        install
        and observation_age(install["completedUtc"], now) < -READINESS_CLOCK_SKEW
    ):
        install = None
    db.execute(
        "UPDATE device_campaign SET installation = ?, installation_seen = ? WHERE device_id = ?",
        (json.dumps(install) if install else None, now_utc, device_id),
    )
    previous = read_campaign_guest(db, device_id)
    observation = None
    if (
        active["mode"] == "exam"
        and readiness is not None
        and readiness["revision"] == active["revision"]
    ):
        row = read_readiness(db, device_id)
        accepted = json.loads(row["observation"]) if row else None
        if (
            accepted
            and same_fields(accepted, readiness, (*SESSION_FIELDS, "observedUtc"))
            and fresh_observation(accepted, now)
            and (
                previous is None
                or (
                    readiness["revision"],
                    readiness["bootUtc"],
                    readiness["observedUtc"],
                )
                > (previous["revision"], previous["bootUtc"], previous["observedUtc"])
            )
        ):
            same_boot = previous and same_fields(
                previous, accepted, ("revision", "bootUtc")
            )
            state = client["guestState"] or "unknown"
            if state == "absent" and not accepted["machineReady"]:
                state = "unknown"
            last_session = (
                accepted["guestSessionId"]
                if state == "present"
                else (previous["lastGuestSessionId"] if same_boot else None)
            )
            same_guest = same_boot and accepted["guestSessionId"] in (
                None,
                previous["lastGuestSessionId"],
            )
            student = previous.get("confirmedStudent") if same_guest else None
            previous_cert = previous.get("ltiCertId") if previous else None
            cert_id = previous_cert if same_guest else None
            previous_binding = get_lti_binding(db, previous) if same_guest else None
            work_started = bool(same_guest and previous.get("networkWorkStarted"))
            if previous_binding and previous_binding["state"] == "verified":
                # Совместимость с подтверждённым сеансом до обновления контроллера.
                work_started |= (
                    previous_binding["device_id"] == device_id
                    and previous_binding["exam_id"] == active["examId"]
                    and previous_binding["revision"] == accepted["revision"]
                    and previous_binding["boot_utc"] == accepted["bootUtc"]
                    and previous_binding["guest_session_id"] == last_session
                )
            last_exit = (
                previous.get("lastGuestExit")
                if previous and previous.get("examId") == active["examId"]
                else None
            )
            observation = {
                **{
                    key: accepted[key]
                    for key in (*SESSION_FIELDS, "observedUtc", "receivedUtc")
                },
                "examId": active["examId"],
                "state": state,
                "alertId": None,
                "lastGuestSessionId": last_session,
                "confirmedStudent": student,
                "lastGuestExit": last_exit,
                "ltiCertId": cert_id,
                # После подтверждённого LTI тот же Guest больше не получает Moodle.
                # Истечение/смена сертификата и временный unknown не сбрасывают фазу.
                "networkWorkStarted": work_started,
                # Подтверждение относится лишь к этому свежему readiness, не наследуется.
                "networkPhase": client.get("networkPhase") if state == "present" else None,
            }
            if same_guest and state != "absent":
                for field in ("routeIssue", "networkRequestedUtc"):
                    if field in previous:
                        observation[field] = previous[field]
            if previous_cert and (not same_guest or state == "absent"):
                db.execute(
                    "UPDATE lti_guest_bindings SET closed = 1 WHERE cert_id = ? AND closed = 0",
                    (previous_cert,),
                )
            if (
                last_session
                and state == "absent"
                and not ended_guest_matches(observation, last_exit)
            ):
                binding = get_lti_binding(db, observation)
                name = (
                    (binding["student"] if binding["state"] == "verified" else None)
                    if binding
                    else student
                )
                if name:
                    observation["lastGuestExit"] = {
                        "revision": observation["revision"],
                        "bootUtc": observation["bootUtc"],
                        "guestSessionId": last_session,
                        "exitedUtc": observation["observedUtc"],
                        "student": name,
                        "source": "lti" if binding else "manual",
                    }
            if observation["state"] in ("present", "absent"):
                for row in db.execute(
                    "SELECT alert_id, report FROM device_alerts WHERE device_id = ? AND acknowledgement IS NOT NULL AND cancelled = 0",
                    (device_id,),
                ).fetchall():
                    if not matches_alert_session(
                        json.loads(row["report"]), observation
                    ):
                        db.execute(
                            "UPDATE device_alerts SET cancelled = 1 WHERE device_id = ? AND alert_id = ?",
                            (device_id, row["alert_id"]),
                        )
            if state == "absent":
                observation.update(confirmedStudent=None, ltiCertId=None, networkWorkStarted=False)

    alert = None
    alert_report = client["alert"]
    if alert_report is not None and all(
        timestamp is None or observation_age(timestamp, now) >= -READINESS_CLOCK_SKEW
        for timestamp in (
            alert_report["receivedUtc"],
            alert_report["shownUtc"],
            alert_report["acknowledgedUtc"],
        )
    ):
        alert = record_alert(db, device_id, alert_report, observation)
    if observation is None:
        return None
    if alert and matches_alert_session(alert, observation):
        observation["alertId"] = alert["alertId"]
    db.execute(
        "UPDATE device_campaign SET guest_observation = ? WHERE device_id = ?",
        (json.dumps(observation), device_id),
    )
    if not alert or observation["alertId"] is None or alert["phase"] == "acknowledged":
        return None
    row = db.execute(
        "SELECT acknowledgement, cancelled FROM device_alerts WHERE device_id = ? AND alert_id = ?",
        (device_id, alert["alertId"]),
    ).fetchone()
    if not row["acknowledgement"] or row["cancelled"] or not accepted["machineReady"]:
        return None
    command = json.loads(row["acknowledgement"])
    if command["expiresUtc"] <= now_utc:
        return None
    return {key: value for key, value in command.items() if key != "requestedUtc"}


def is_local_cleanup(report):
    return (
        report
        and report["outcome"] == "overridden"
        and report["reason"] == "local-normal-source-confirmed"
    )


def installation_status(db, device_id, expected_version, now, compatibility=None):
    row = db.execute(
        "SELECT installation, installation_seen FROM device_campaign WHERE device_id = ?",
        (device_id,),
    ).fetchone()
    if (
        row
        and row["installation"]
        and row["installation_seen"]
        and elapsed_seconds(row["installation_seen"], now) < READINESS_TIMEOUT
    ):
        report = json.loads(row["installation"])
        return {
            "status": "installed"
            if report["version"] == expected_version or compatibility == (expected_version, report["version"])
            else "other-release",
            **report,
        }
    return {"status": "unconfirmed"}


def confirmed_report(db, device_id, active, report, now):
    if not report or report["revision"] != active["revision"]:
        return None
    seen = db.execute(
        "SELECT report_observation, report_seen FROM device_campaign WHERE device_id = ?",
        (device_id,),
    ).fetchone()
    if not seen:
        return report if fresh_observation(report, now) else None
    if (
        seen["report_observation"]
        and elapsed_seconds(seen["report_seen"], now) < READINESS_TIMEOUT
        and same_fields(report, json.loads(seen["report_observation"]), RESULT_FIELDS)
    ):
        return report
    return None


def support_snapshot(db, device_id, now):
    row = db.execute(
        "SELECT snapshot, received_utc FROM device_support WHERE device_id = ?",
        (device_id,),
    ).fetchone()
    if not row:
        return None
    return {
        **json.loads(row["snapshot"]),
        "receivedUtc": row["received_utc"],
        "fresh": elapsed_seconds(row["received_utc"], now) < READINESS_TIMEOUT,
    }


def device_display_fields(support):
    support = support or {}
    computer, admin = support.get("computerName"), support.get("adminName")
    return {
        "displayName": admin or computer,
        "computerName": computer,
        "adminName": admin,
    }


def can_recover_unstarted_exam(db, device_id, active, exam_id, support, now):
    if (
        active["examId"] != exam_id
        or not support
        or not support["fresh"]
        or support["revision"] != active["revision"]
        or support["console"] == "unknown"
    ):
        return False
    device = device_row(db, device_id)
    report = confirmed_report(
        db, device_id, active, json.loads(device["latest_report"] or "null"), now
    )
    if not report or report["outcome"] not in ("blocked", "error"):
        return False
    readiness = read_readiness(db, device_id)
    last_ready = (
        json.loads(readiness["last_machine_confirmation"])
        if readiness and readiness["last_machine_confirmation"]
        else None
    )
    if last_ready and last_ready["revision"] == active["revision"]:
        return False
    return (
        db.execute(
            "SELECT 1 FROM lti_guest_bindings WHERE device_id = ? AND exam_id = ?",
            (device_id, exam_id),
        ).fetchone()
        is None
    )


def reset_place_confirmation(db, device_id, exam_id):
    if current_assignment(db, device_id)["examId"] == exam_id:
        observation = read_campaign_guest(db, device_id)
        binding = (
            get_lti_binding(db, observation)
            if observation and observation.get("examId") == exam_id
            else None
        )
        if not verified_lti(binding):
            db.execute(
                "UPDATE device_readiness SET guest_confirmed = 0 WHERE device_id = ?",
                (device_id,),
            )
        if observation and observation.pop("confirmedStudent", None) is not None:
            db.execute(
                "UPDATE device_campaign SET guest_observation = ? WHERE device_id = ?",
                (json.dumps(observation), device_id),
            )
