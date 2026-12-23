"""Окно экзамена и безопасное групповое назначение."""

import json
import math
from exam_controller.exams.route import route_decision
from exam_controller.exams.campaigns import (
    confirmed_report,
    installation_status,
    is_local_cleanup,
    support_snapshot,
)
from exam_controller.contracts.constants import (
    MAX_REVISION,
    READINESS_CLOCK_SKEW,
    READINESS_TIMEOUT,
    SELECTED_SCOPE,
    SESSION_FIELDS,
)
from exam_controller.devices.registry import (
    assign_locked,
    current_assignment,
    device_row,
)
from exam_controller.contracts.validation import parse_utc
from exam_controller.devices.readiness import elapsed_seconds, fresh_observation, observation_age
from exam_controller.exams.sessions import (
    get_place,
    same_fields,
    exit_target,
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


def admission(code, reason, action):
    return {"ready": code in ("ready", "assigned"), "code": code, "reason": reason, "action": action}


def selected_admission_block(db, exam_id, now, selected_lti):
    if not selected_lti:
        return admission("lti-disabled", "Не настроен вход LTI",
                         "Администратору нужно включить выдачу сертификатов LTI на контроллере.")
    if exam_id == SELECTED_SCOPE and any(
        exam_window(db, row["exam_id"], now)["state"] == "active"
        for row in db.execute("SELECT exam_id FROM exam_windows WHERE auto_version IS NOT NULL")
    ):
        return admission("automatic-window", "Есть автоматический допуск",
                         "Закройте действующий автоматический допуск перед выбором отдельных ПК.")
    return None


def clock_block(observed, received, now, *, boot_utc=None):
    # Сравниваем часы в момент приёма одного опроса. Возраст просматриваемой
    # строки и время завершения перехода normal не являются сдвигом часов.
    if not observed or elapsed_seconds(received, now) >= READINESS_TIMEOUT:
        return None
    delta = observation_age(observed, parse_utc(received))
    if delta >= READINESS_TIMEOUT:
        code, direction = "clock-behind", "отстаёт"
    elif delta < -READINESS_CLOCK_SKEW or (boot_utc and boot_utc > received):
        code, direction = "clock-ahead", "спешит"
    else:
        return None
    seconds = str(round(abs(delta))) if abs(delta) >= 1 else "<1"
    return admission(code, f"ПК {direction} на {seconds} с",
                     "Проверьте часы Windows и синхронизацию с сервером. "
                     "Возможна задержка доставки. Дождитесь нового опроса и обновите список.")


def recovery_block(support):
    if support and support.get("recovery"):
        if not support["fresh"]:
            return admission("boot-stale", "Нет свежего опроса", "Последний отчёт о восстановлении устарел.")
        reason = support["recovery"]["reason"]
        if reason == "account-restart":
            return admission("account-restart", "Нужна перезагрузка Windows", "Завершите обновление и проверьте плитки входа.")
        if reason == "account-manager":
            return admission("account-manager", "Не подтверждена очистка Guest", "Проверьте службу shpamsvc и профили пользователей.")
        guest = reason == "previous-guest"
        return admission("boot-normal-pending",
                         "На связи, проверяется прежний Guest" if guest else "На связи, восстанавливается обычный режим",
                         "Дождитесь подтверждения обычного режима. Если ожидание затянулось, проверьте локальный журнал.")
    return None


def normal_admission(db, device_id, active, report, version, now, compatibility):
    boot = db.execute(
        "SELECT * FROM device_boots WHERE device_id = ?", (device_id,)
    ).fetchone()
    support = support_snapshot(db, device_id, now)
    if block := recovery_block(support):
        return block
    boot_recent = boot and elapsed_seconds(boot["received_utc"], now) < READINESS_TIMEOUT
    if support:
        clock = clock_block(support.get("observedUtc"), support["receivedUtc"], now,
                            boot_utc=support.get("bootUtc"))
        if clock:
            return clock
        if boot and support["fresh"] and support.get("bootUtc") and support["bootUtc"] < boot["boot_utc"]:
            return admission("boot-earlier", "Более ранняя загрузка",
                             "Дождитесь следующего опроса. Если время Windows перевели назад и отказ сохраняется, "
                             "перезагрузите ПК в обычном режиме.")
    if not boot:
        return admission("boot-missing", "Нет данных о загрузке",
                         "Убедитесь, что ПК включён и клиент ExamLab передаёт отчёты. Обновите список.")
    if not boot_recent:
        return admission("boot-stale", "Нет свежего опроса",
                         f"Более {READINESS_TIMEOUT} с нет подтверждения загрузки. Проверьте связь ПК с сервером.")
    if not fresh_observation({"observedUtc": boot["observed_utc"]}, now):
        return clock_block(boot["observed_utc"], boot["received_utc"], now) or admission(
            "observation-stale", "Наблюдение устарело",
            "Дождитесь следующего опроса. Если отказ повторяется, проверьте часы Windows и связь.")
    installation = installation_status(db, device_id, version, now, compatibility)
    if installation["status"] == "unconfirmed":
        return admission("installation-unknown", "Нет отчёта установки",
                         "Проверьте итог установки ExamLab на ПК и дождитесь передачи свежего отчёта.")
    if installation["status"] != "installed":
        return admission("other-release", "Другая версия ExamLab",
                         f"На ПК выпуск {installation['version'][:12]}, нужен {str(version)[:12]}. Обновите установку.")
    roster = db.execute("SELECT reset_utc FROM teacher_roster WHERE id = 1").fetchone()
    if roster and roster["reset_utc"] and installation["completedUtc"] <= roster["reset_utc"]:
        return admission("roster-reset", "Список ПК сброшен",
                         "Повторите установку после сброса списка ПК.")
    if not report:
        return admission("report-missing", "Нет подтверждения режима",
                         "Дождитесь актуального отчёта об обычном режиме для текущего назначения.")
    if report["observedUtc"] < boot["boot_utc"]:
        return admission("previous-boot", "Отчёт до перезагрузки",
                         "Дождитесь подтверждения обычного режима после последней загрузки Windows.")
    source_normal = (
        active["mode"] == "normal" and report["mode"] == "normal"
        and report["outcome"] == "source-applied"
        and report["reason"] == "normal-sources-confirmed-usb-pending"
    )
    if not (active["mode"] == "normal" and report["outcome"] == "applied"
            or source_normal or is_local_cleanup(report)):
        if report["reason"] == "autologon-restore-pending":
            return admission("autologon", "Проверьте автовход",
                             "Завершите восстановление автовхода Windows и проверьте обычный режим.")
        return admission("normal-unconfirmed", "Обычный режим не подтверждён",
                         "Проверьте результат возврата на ПК и дождитесь подтверждения обычного режима.")
    if not support or not support["fresh"] or support["revision"] != active["revision"]:
        return admission("support-missing", "Нет свежих данных о сеансах",
                         "Дождитесь сведений о сеансах Windows для текущего назначения и обновите список.")
    if source_normal or support.get("observedUtc"):
        if support.get("bootUtc") != boot["boot_utc"] or not support.get("observedUtc"):
            return admission("support-boot", "Нет сеансов текущей загрузки",
                             "Дождитесь отчёта о сеансах после последней загрузки Windows.")
        if not fresh_observation(support, now):
            return admission("support-stale", "Данные о сеансах устарели",
                             "Дождитесь нового опроса и обновите список.")
        if source_normal and report["observedUtc"] > support["observedUtc"]:
            return admission("support-before-normal", "Данные до смены режима",
                             "Дождитесь проверки сеансов после перехода в обычный режим.")
    if support["console"] == "guest-present":
        return admission("guest-present", "Guest ещё в системе",
                         "Завершите сеанс Guest в Windows и дождитесь нового опроса.")
    if support["console"] != "guest-absent":
        return admission("guest-unknown", "Нет данных о выходе Guest",
                         "Проверьте состояние Guest на ПК и дождитесь подтверждения выхода.")
    if support.get("usersSignedOut") is not True:
        if support.get("usersSignedOut") is None:
            return admission("sessions-unknown", "Нет данных о выходе",
                             "Клиент не передал результат проверки сеансов Windows. Проверьте версию клиента.")
        return admission("sessions-open", "Выход не подтверждён",
                         "Выйдите из всех сеансов Windows, включая отключённые и заблокированные. "
                         "Если все вышли, проверьте доступность сведений о сеансах.")
    return admission("ready", "Можно назначить", "Выберите ПК и нажмите E.")


def ready_for_assignment(db, device_id, version, now, compatibility=None):
    device = device_row(db, device_id)
    active = current_assignment(db, device_id)
    report = confirmed_report(db, device_id, active, json.loads(device["latest_report"] or "null"), now)
    return normal_admission(db, device_id, active, report, version, now, compatibility)["ready"]


def exam_admission(db, device_id, active, report, exam_id, version, now, automatic_lti,
                   compatibility=None, *, preview=False):
    """Единственное решение для строки панели и явной команды E в транзакции."""
    if block := recovery_block(support_snapshot(db, device_id, now)):
        return block
    if active["mode"] == "exam" and not is_local_cleanup(report):
        if active["examId"] != exam_id:
            return admission("other-exam", "Назначен другой экзамен",
                             "Проверьте текущее назначение и завершите работу в прежнем режиме.")
        return admission("assigned", "Уже назначен", "Проверьте результат применения режима на ПК.")
    if active["revision"] == MAX_REVISION:
        return admission("revision-limit", "Исчерпаны номера назначений",
                         "Обратитесь к администратору контроллера.")
    window = exam_window(db, exam_id, now)["state"]
    if window == "ended":
        return admission("window-ended", "Допуск закрыт",
                         "Завершите текущую группу перед новым назначением.")
    if not automatic_lti:
        return admission("ready", "Можно назначить", "Выберите ПК и нажмите E.")
    if window == "not-started" and not (preview and exam_id == SELECTED_SCOPE):
        return admission("window-not-started", "Допуск ещё не открыт",
                         "Откройте допуск в панели экзамена.")
    return normal_admission(db, device_id, active, report, version, now, compatibility)


def auto_assign_ready_places(db, now, *, device_id=None, compatibility=None, route_dir=None):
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
    if route_dir is not None and not route_decision(
        route_dir, window["exam_id"], now, exam_window(db, window["exam_id"], now)["endsUtc"]
    )["ready"]:
        return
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
        if ready_for_assignment(db, selected, window["auto_version"], now, compatibility):
            assign_locked(db, selected, window["exam_id"])


def group_assign(
    db, exam_id, mode, selection, targets, now, *, automatic_lti=False, version=None, compatibility=None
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
                ready_for_assignment(db, device_id, version, now, compatibility)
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
            if mode == "exam":
                decision = exam_admission(
                    db, device_id, active, report, exam_id, version, now, automatic_lti, compatibility
                )
                if not decision["ready"]:
                    results.append({
                        "deviceId": device_id, "status": "blocked", "examAdmission": decision,
                        "reason": f"{decision['reason']}. {decision['action']}",
                    })
                    continue
            elif active["mode"] == "exam" and active["examId"] != exam_id:
                raise ValueError("Назначен другой экзамен")
            target = targets.get(device_id)
            if mode == "normal" and local_cleanup and target is not None:
                raise ValueError("ПК уже локально вышел из экзамена. Обновите список")
            if mode == "normal" and active["mode"] == "exam" and not local_cleanup:
                expected = exit_target(db, device_id, active, now)
                if expected is None:
                    raise ValueError("Выход Guest не подтверждён")
                if target is None:
                    raise ValueError(
                        "Выберите подтверждённый сеанс Guest в обновлённой панели"
                    )
                if not same_fields(target, expected, SESSION_FIELDS):
                    raise ValueError(
                        "Сеанс Guest изменился или связь устарела. Обновите список"
                    )
            force = mode == "exam" and bool(local_cleanup)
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
