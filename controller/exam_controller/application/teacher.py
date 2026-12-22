"""Авторизация и выполнение команд преподавателя."""

from contextlib import closing
import json
import sqlite3
from uuid import uuid4
from datetime import timedelta
from exam_controller.contracts import clock
from exam_controller.exams.alerts import request_acknowledgement
from exam_controller.exams.campaigns import (
    can_recover_unstarted_exam,
    device_display_fields,
    reset_place_confirmation,
    support_snapshot,
)
from exam_controller.contracts.constants import (
    FILE_TRACE_EXAM_PREFIX,
    IDENTIFIER,
    READINESS_TIMEOUT,
    SESSION_FIELDS,
    SELECTED_SCOPE,
    TEACHER_ACTIONS,
)
from exam_controller.devices.registry import (
    assign_locked,
    current_assignment,
    device_row,
)
from exam_controller.exams.assignments import (
    auto_assign_ready_places,
    current_selected_window,
    selected_admission_block,
    exam_window,
    group_assign,
)
from exam_controller.contracts.validation import (
    iso_utc,
    valid_code,
    valid_session_target,
    valid_text,
)
from exam_controller.devices.readiness import confirm_guest_locked, device_status
from exam_controller.exams.sessions import (
    campaign_observation,
    can_submit_after_exit,
    ended_guest_matches,
    get_lti_binding,
    get_place,
    read_campaign_guest,
    same_fields,
    selected_guest,
    submission_for_place,
    verified_lti,
    network_work_acknowledged,
)
from exam_controller.persistence.database import connect
from exam_controller.presentation.readiness import teacher_snapshot


def teacher_dispatch(
    db_path, owner_uid, expected_version, uid, request, *, automatic_lti_exams=(), selected_lti=False, compatibility=None
):
    if not isinstance(request, dict):
        raise ValueError("Недопустимая команда TUI")
    action = request.get("action")
    required = {"action", "examId", "version"}
    allowed_extra = {"targets"} if action == "normal" else set()
    if (
        not isinstance(action, str)
        or action not in TEACHER_ACTIONS
        or not (required | TEACHER_ACTIONS[action])
        <= request.keys()
        <= (required | TEACHER_ACTIONS[action] | allowed_extra)
        or not valid_code(IDENTIFIER, request["examId"])
        or request["version"] != expected_version
    ):
        raise ValueError("Недопустимая команда TUI")
    if action == "dismiss" and uid != owner_uid:
        raise PermissionError("Снятие тревоги доступно владельцу")
    if action == "recover-normal" and uid != owner_uid:
        raise PermissionError("Восстановление обычного режима доступно владельцу")
    exam_id, version = request["examId"], request["version"]
    if exam_id.startswith(FILE_TRACE_EXAM_PREFIX) and uid != owner_uid:
        raise PermissionError("Файловая диагностика доступна владельцу")
    selected = exam_id == SELECTED_SCOPE or exam_id.startswith(SELECTED_SCOPE + "-")
    automatic_lti = selected or exam_id in automatic_lti_exams
    if automatic_lti and action in ("bind", "move"):
        raise ValueError("Для этого экзамена ФИО поступают из Moodle через LTI")
    read_only = action in ("list", "details")
    try:
        with closing(connect(db_path, read_only=read_only)) as db, db:
            db.execute("BEGIN" if read_only else "BEGIN IMMEDIATE")
            now = clock.utc_now()
            initial = exam_id == SELECTED_SCOPE
            admission_block = None
            if selected:
                current = current_selected_window(db, now)
                if action == "list" and initial:
                    exam_id = current or SELECTED_SCOPE
                elif current != (None if initial else exam_id):
                    raise ValueError("Назначения изменились. Обновите панель")
                if action == "start-exam" or request.get("devices") == "*":
                    raise ValueError("Отметьте нужные ПК и нажмите E")
                admission_block = selected_admission_block(db, exam_id, now, selected_lti)
                if action == "exam":
                    if admission_block:
                        raise ValueError(admission_block["action"])
                    if initial:
                        exam_id = f"{SELECTED_SCOPE}-{uuid4().hex}"
                        open_window(db, exam_id, now, None)
                        db.execute("INSERT INTO selected_exam_windows VALUES (?)", (exam_id,))
                elif initial and action not in ("list", "details"):
                    raise ValueError("Сначала назначьте экзаменационный режим")
            elif action == "start-exam" and automatic_lti and current_selected_window(db, now):
                raise ValueError("Сначала завершите работу с выбранными ПК")
            result = teacher_command(
                db,
                uid,
                owner_uid,
                exam_id,
                version,
                action,
                request,
                now,
                automatic_lti=automatic_lti, compatibility=compatibility, admission_block=admission_block,
            )
            if initial and action == "list":
                result["selectedId"] = exam_id
            if initial and action == "exam":
                if not any(row["status"] == "pending" for row in result):
                    db.rollback()
                    exam_id = SELECTED_SCOPE
                return {"selectedId": exam_id, "results": result}
            return result
    except sqlite3.Error:
        raise ValueError("База контроллера недоступна") from None


def open_window(db, exam_id, now, auto_version):
    db.execute(
        """INSERT OR IGNORE INTO exam_windows
           (exam_id, started_utc, ends_utc, ended_utc, auto_version)
           VALUES (?, ?, ?, NULL, ?)""",
        (exam_id, iso_utc(now), iso_utc(now + timedelta(minutes=200)), auto_version),
    )


def teacher_command(
    db, uid, owner_uid, exam_id, version, action, request, now, *, automatic_lti=False,
    compatibility=None, admission_block=None,
):
    if action in ("start-exam", "end-exam"):
        if action == "start-exam":
            open_window(db, exam_id, now, version if automatic_lti else None)
            if automatic_lti:
                db.execute(
                    "UPDATE exam_windows SET auto_version = COALESCE(auto_version, ?) WHERE exam_id = ?",
                    (version, exam_id),
                )
                auto_assign_ready_places(db, now, compatibility=compatibility)
        else:
            if exam_window(db, exam_id, now)["state"] == "not-started":
                raise ValueError("Экзамен ещё не начат")
            db.execute(
                "UPDATE exam_windows SET ended_utc = COALESCE(ended_utc, ?) WHERE exam_id = ?",
                (iso_utc(now), exam_id),
            )
        return exam_window(db, exam_id, now)
    if action == "list":
        devices = db.execute("""SELECT d.*, s.snapshot AS support_label FROM devices d
            LEFT JOIN device_support s USING (device_id)
            LEFT JOIN device_campaign c USING (device_id)
            LEFT JOIN teacher_roster r ON r.id = 1
            WHERE r.reset_utc IS NULL OR json_extract(c.installation, '$.completedUtc') > r.reset_utc
            ORDER BY d.device_id""")
        return {
            "owner": uid == owner_uid,
            "examWindow": exam_window(db, exam_id, now),
            "places": [
                {
                    **teacher_snapshot(
                        db, device, exam_id, version, now, automatic_lti=automatic_lti,
                        compatibility=compatibility, admission_block=admission_block,
                    ),
                    **device_display_fields(
                        json.loads(device["support_label"] or "null")
                    ),
                }
                for device in devices
            ],
        }
    if action in ("exam", "normal"):
        selected = request["devices"]
        if selected != "*" and (
            not isinstance(selected, list)
            or not 1 <= len(selected) <= 100
            or any(not valid_code(IDENTIFIER, device_id) for device_id in selected)
            or len(set(selected)) != len(selected)
        ):
            raise ValueError(
                "Укажите номера зарегистрированных ПК или * для всех мест выбранного экзамена"
            )
        targets = request.get("targets", {})
        if (
            not isinstance(targets, dict)
            or len(targets) > 100
            or any(
                not valid_code(IDENTIFIER, device_id)
                or (selected != "*" and device_id not in selected)
                or not valid_session_target(target)
                for device_id, target in targets.items()
            )
        ):
            raise ValueError("Недопустимая привязка текущего сеанса")
        return group_assign(
            db,
            exam_id,
            action,
            selected,
            targets,
            now,
            automatic_lti=automatic_lti,
            version=version, compatibility=compatibility,
        )
    device_id = request["deviceId"]
    device = device_row(db, device_id) if valid_code(IDENTIFIER, device_id) else None
    if device is None:
        raise ValueError("ПК не зарегистрирован")
    if action == "details":
        result = teacher_snapshot(
            db, device, exam_id, version, now, details=True, automatic_lti=automatic_lti,
            compatibility=compatibility, admission_block=admission_block,
        )
        support = support_snapshot(db, device_id, now)
        result.update(device_display_fields(support))
        if uid == owner_uid:
            result["support"] = support
            result["canRecoverNormal"] = can_recover_unstarted_exam(
                db, device_id, result["device"]["assignment"], exam_id, support, now
            )
        return result
    if action == "recover-normal":
        active = current_assignment(db, device_id)
        support = support_snapshot(db, device_id, now)
        if (
            type(request["revision"]) is not int
            or request["revision"] != active["revision"]
            or not can_recover_unstarted_exam(
                db, device_id, active, exam_id, support, now
            )
        ):
            raise ValueError(
                "Восстановление доступно после свежего отчёта о сбое до начала экзамена"
            )
        return assign_locked(db, device_id, None)
    place = None if automatic_lti else get_place(db, device_id, exam_id)
    if action == "bind":
        student = request["student"]
        if not valid_text(student, 100):
            raise ValueError("Укажите ФИО без управляющих символов")
        if not place or place["student"] != student:
            db.execute(
                """INSERT INTO exam_places (exam_id, device_id, student) VALUES (?, ?, ?)
                       ON CONFLICT (exam_id, device_id) DO UPDATE SET student = excluded.student, submission = NULL""",
                (exam_id, device_id, student),
            )
            reset_place_confirmation(db, device_id, exam_id)
        return {"student": student}
    if action == "move":
        destination = request["destination"]
        if (
            not valid_code(IDENTIFIER, destination)
            or not device_row(db, destination)
            or not place
        ):
            raise ValueError("Проверьте исходное и новое место")
        if get_place(db, destination, exam_id):
            raise ValueError("На новом месте уже есть студент")
        db.execute(
            "UPDATE exam_places SET device_id = ?, submission = NULL WHERE device_id = ? AND exam_id = ?",
            (destination, device_id, exam_id),
        )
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
        if observation.get("networkWorkStarted") and not network_work_acknowledged(db, device_id, observation, now):
            raise ValueError("Ожидается подтверждение закрытия Moodle на ПК")
        if binding is not None and binding["closed"]:
            raise ValueError("Сеанс Guest уже завершён")
        if request["checks"] != ["file", "project", "wazuh"]:
            raise ValueError("Подтвердите файловый запрет, проект и Wazuh")
        confirmation = confirm_guest_locked(
            db,
            device_id,
            target["revision"],
            target["bootUtc"],
            target["guestSessionId"],
        )
        if binding is None:
            observation["confirmedStudent"] = place["student"]
            db.execute(
                "UPDATE device_campaign SET guest_observation = ? WHERE device_id = ?",
                (json.dumps(observation), device_id),
            )
        return confirmation
    after_exit = (
        active["examId"] == exam_id
        and can_submit_after_exit(place, observation, binding)
        and ended_guest_matches(observation, target)
    )
    if not after_exit:
        selected_guest(db, device, exam_id, target, now)
        if observation.get("networkWorkStarted") and not network_work_acknowledged(db, device_id, observation, now):
            raise ValueError("Ожидается подтверждение закрытия Moodle на ПК")
        snapshot = device_status(db, device, now, READINESS_TIMEOUT)
        if (binding is not None and binding["closed"]) or not snapshot["readiness"][
            "guestReady"
        ]:
            raise ValueError("Сначала подтвердите место и текущий сеанс Guest")
    previous = submission_for_place(place, binding)
    if previous and same_fields(previous, target, SESSION_FIELDS):
        return previous
    receipt = {**target, "confirmedUtc": iso_utc(now), "confirmedByUid": uid}
    if binding is None:
        db.execute(
            "UPDATE exam_places SET submission = ? WHERE device_id = ? AND exam_id = ?",
            (json.dumps(receipt), device_id, exam_id),
        )
    else:
        db.execute(
            "UPDATE lti_guest_bindings SET submission = ? WHERE cert_id = ?",
            (json.dumps(receipt), binding["cert_id"]),
        )
    return receipt
