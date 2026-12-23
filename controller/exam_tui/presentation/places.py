"""Чистое представление состояния места и подсказки преподавателю."""

from rich.text import Text

from exam_tui.presentation.labels import (
    ALERT,
    ALERT_REASON,
    CONNECTION,
    CONNECTION_BRIEF,
    CYAN,
    GREEN,
    GUEST_ISSUE,
    IDENTITY_REFUSAL,
    INSTALLATION,
    MANUAL_STUDENT,
    RED,
    REPORT,
    REPORT_REASON,
    YELLOW,
)


def exam_places(places, exam_id, *, manual=False):
    return {
        row["deviceId"]
        for row in places
        if row["examId"] == exam_id or (manual and row["student"] is not None)
    }


def place_student(row, *, manual=False):
    if row.get("sessionIdentityStatus") in IDENTITY_REFUSAL:
        return None
    if row.get("sessionStudentSource") == "lti":
        return row.get("sessionStudent")
    if manual:
        return row.get("sessionStudent") or row["student"]
    return None


def visible_guest_exit(row, *, manual=False):
    last_exit = row.get("lastGuestExit")
    if last_exit and (manual or last_exit.get("source") == "lti"):
        return last_exit
    return None


def place_label(row):
    row = row or {}
    computer, admin = row.get("computerName"), row.get("adminName")
    if computer and admin and computer.casefold() != admin.casefold():
        return f"{computer} · {admin}"
    return computer or admin or row.get("displayName") or "Без имени"


def place_title(row, *, manual=False):
    device = place_label(row)
    student = place_student(row, manual=manual)
    if not student:
        return device
    label = (
        "Привязка Guest" if row.get("sessionStudentSource") == "lti" else MANUAL_STUDENT
    )
    return f"{device}\n{label} · {student}"


def visible_report(value):
    if isinstance(value, dict):
        return {
            key: visible_report(item)
            for key, item in value.items()
            if key != "deviceId"
            and (key != "guestIssue" or (isinstance(item, str) and item in GUEST_ISSUE))
        }
    if isinstance(value, list):
        return [visible_report(item) for item in value]
    return value


def alert_label(alert):
    return ALERT_REASON.get(alert["reason"], alert["reason"])


def waiting_for_exam(row):
    """Срок ожидания первого отчёта определяет контроллер."""
    alert = row["alert"]
    return (
        row.get("preparationPending") is True
        and row["assignedMode"] == "exam"
        and row["reportStatus"] in ("pending", "offline")
        and row["connection"] in ("fresh", "stale")
        and row.get("connectionAgeSeconds") is not None
        and not row.get("guestIssue")
        and not (alert and alert["current"])
    )


def connection_label(row, *, brief=False):
    state = row["connection"]
    if state == "stale" and waiting_for_exam(row):
        return ("Ждём" if brief else "ожидаем опрос"), YELLOW
    label, color = CONNECTION[state]
    return (CONNECTION_BRIEF[state] if brief else label), color


def guest_issue(row):
    if (
        row["assignedMode"] != "exam"
        or row["connection"] != "fresh"
        or row["reportStatus"] in ("blocked", "error", "overridden")
        or waiting_for_exam(row)
    ):
        return None
    issue = row.get("guestIssue")
    if not issue and row["guestState"] != "unknown":
        return None
    # Старые агенты передают только unknown. Не угадываем причину и
    # не показываем содержимое неизвестного поля преподавателю.
    if not isinstance(issue, str) or issue not in GUEST_ISSUE:
        issue = "guest-unconfirmed"
    return GUEST_ISSUE[issue]


def machine_report(row):
    if waiting_for_exam(row):
        return "ожидается первый отчёт об экзамене", YELLOW
    if row["reportReason"] == "local-normal-source-confirmed":
        return "источники политик очищены локально", CYAN
    if row["reportStatus"] == "source-applied":
        if row["assignedMode"] == "normal":
            return "источники политик очищены", GREEN
        return "политики ПК применены", GREEN
    if row["reportStatus"] == "applied":
        return "режим применён", GREEN
    return REPORT[row["reportStatus"]]


def normal_note(row):
    if row["reportReason"] == "local-normal-source-confirmed":
        return "Экзамен снят на этом ПК. Для занятий войдите в Windows под обычной учётной записью."
    if row["reportReason"] == "normal-sources-confirmed-usb-pending":
        return "Настройки обычного режима подтверждены. Проверка USB ожидается."
    return None


def reported_mode(row):
    if waiting_for_exam(row):
        return "Назначен", YELLOW
    if guest_issue(row):
        return "Проверка", YELLOW
    if row["connection"] != "fresh":
        return "Нет данных", YELLOW
    if normal_note(row):
        return "Обычный*", CYAN
    if row["reportStatus"] == "applied":
        return ("Экзамен" if row["assignedMode"] == "exam" else "Обычный"), GREEN
    if row["reportStatus"] == "source-applied":
        if row["assignedMode"] == "normal":
            return "Возврат", CYAN
        return ("Экзамен" if row.get("guestReady") else "Подгот."), CYAN
    if row["reportStatus"] == "blocked":
        return "Отказ", RED
    if row["reportStatus"] == "error":
        return "Ошибка", RED
    return "Ждём ответ", YELLOW


def selected_targets(rows, selection):
    """Фиксируем адресатов до подтверждения. Новая сводка не расширяет список."""
    ready, withheld, assigned = [], [], []
    for device in selection:
        row = rows[device]
        admission = row.get("examAdmission")
        if admission and admission.get("code") == "assigned":
            assigned.append(place_label(row))
            continue
        if admission and admission.get("ready") is True:
            ready.append(device)
            continue
        if admission:
            reason = f"{admission['reason']}\n{admission['action']}"
        else:
            reason = "Нет сведений о допуске. Обновите список и проверьте версию контроллера."
        withheld.append(f"{place_label(row)} · {reason}")
    return ready, withheld, assigned


def admission_guidance(row, *, brief=False):
    admission = row.get("examAdmission")
    if not admission or admission.get("code") == "assigned":
        return None
    if (
        row["assignedMode"] == "exam"
        and row["reportReason"] != "local-normal-source-confirmed"
        and admission.get("code") not in ("clock-behind", "clock-ahead")
    ):
        return None
    message = admission["reason"]
    if not brief and admission.get("action"):
        message += " · " + admission["action"]
    return message, GREEN if admission["ready"] else YELLOW


def report_reason(row, *, brief=False):
    if row["reportStatus"] not in ("blocked", "error"):
        return None
    reason = row["reportReason"]
    return REPORT_REASON.get(reason, (reason, reason))[0 if brief else 1]


def place_guidance(row, exam_id, *, brief=False, owner=False, manual=False):
    def label(short, full, color):
        return short if brief else full, color

    if row["reportStatus"] in ("blocked", "error"):
        return report_reason(row, brief=brief) or "Смотреть отказ", RED
    alert = row["alert"]
    if alert and alert["current"]:
        if alert["status"] == "requested":
            return label(
                "Снятие тревоги", "Ожидается подтверждение снятия от ПК.", YELLOW
            )
        if alert["status"] in ("received", "shown"):
            return ("Снять тревогу" if owner else "Позвать владельца") + (
                "" if brief else "."
            ), RED
        if alert["status"] == "expired":
            return label("Снятие истекло", "Истёк срок команды снятия тревоги.", RED)
    progress = row.get("fileProgress")
    if progress and row["examId"] == exam_id:
        stage = {"scan": "Обход", "apply": "Запреты", "verify": "Сверка",
                 "retry": "Повтор сверки", "rollback": "Снятие запретов"}.get(progress["stage"])
        if stage:
            done, total = progress["done"], progress["total"]
            count = str(done)
            if total:
                approx = "≈" if progress["stage"] in ("verify", "retry") else ""
                count = f"{done}/{total} ({approx}{min(99, done * 100 // total)}%)"
            stale = progress["stale"] or row["connection"] != "fresh"
            age = progress["age"]
            prefix = "Устарело · " if stale else ""
            short = f"{prefix}{stage} {count} · {age} с назад"
            return label(short, f"{short}. С начала подготовки файлов {progress['seconds']} с. Допуска пока нет.", YELLOW)
    if waiting_for_exam(row):
        age = row["connectionAgeSeconds"]
        return label(
            f"Ждём ответ ПК {age} с",
            f"Ждём ответ ПК. Последний опрос {age} с назад. "
            "Не входите в Guest до разрешения.",
            YELLOW,
        )
    if row["examId"] == exam_id and (issue := guest_issue(row)):
        short, reason, color = issue
        if row.get("guestIssue") == "files-checking":
            return label(short, reason, color)
        return label(
            short,
            f"{reason} Не начинайте работу. Если после обновления проблема "
            "сохранится, позовите администратора.",
            color,
        )
    if (admission := admission_guidance(row, brief=brief)) and (
        row["connection"] == "fresh" or not row["examAdmission"]["ready"]
    ):
        return admission
    if row["connection"] != "fresh":
        return label(
            "Ждём опрос",
            "Нет свежей связи с ПК. Проверьте питание и сеть, затем нажмите R.",
            YELLOW,
        )
    if row["reportReason"] == "local-normal-source-confirmed":
        return label(
            "Войти в Windows",
            "Экзамен снят на ПК. Войдите в Windows под обычной учётной записью и проверьте рабочий стол.",
            CYAN,
        )
    if row["examId"] and row["examId"] != exam_id:
        return label("Другой экзамен", f"Другой экзамен — {row['examId']}", YELLOW)
    if row["assignedMode"] == "normal":
        if row["reportStatus"] in ("applied", "source-applied"):
            return label(
                "Обычный вход",
                "Для занятий войдите в Windows под обычной учётной записью.",
                GREEN,
            )
        return label("Ждём отчёт", "Ожидается отчёт о режиме.", YELLOW)
    if identity_refusal := IDENTITY_REFUSAL.get(row.get("sessionIdentityStatus")):
        return label(*identity_refusal, RED)
    student = place_student(row, manual=manual)
    if row.get("routeIssue"):
        return label("Нет допуска PL", f"{row['routeIssue']}. Проверьте доступ перед переходом из Moodle.", RED)
    if row.get("networkPhasePending") and row["guestState"] == "present":
        if row.get("networkAckOverdue"):
            return label("Нет ответа work", "За 90 с ПК не подтвердил закрытие Moodle. Проверьте сеть и состояние агента.", RED)
        return label(
            "Закрытие Moodle",
            "ПК закрывает Moodle и подтверждает доступ только к PrairieLearn.",
            YELLOW,
        )
    if row.get("networkLoginPending"):
        return label(
            "Подготовка сети",
            "ПК подтверждает доступ к Moodle для текущего Guest.",
            YELLOW,
        )
    if row.get("admissionsOpen") is False and row["machineReady"]:
        if (
            row["guestState"] == "present"
            and student
            and row.get("sessionStudentSource") == "lti"
        ):
            return label(
                "Работа продолжается",
                "Допуск закрыт. Открытая работа и текущий Guest сохраняются.",
                GREEN,
            )
        return label(
            "Допуск закрыт",
            "Время допуска завершено. Новые входы и LTI-запуски запрещены.",
            YELLOW,
        )
    if row["guestReady"] and student:
        return label(
            "Можно начинать", "Преподаватель сверил Guest. Можно начинать.", GREEN
        )
    if row["machineReady"]:
        if row["guestState"] == "absent":
            return label("Можно входить", "ПК готов. Можно входить в Guest.", GREEN)
        if row["guestState"] == "present" and student:
            return label(
                "Сверить Guest", "Guest открыт. Подтвердите место и проверки.", YELLOW
            )
        if (
            row["guestState"] == "present"
            and row.get("sessionStudentSource") == "manual"
        ):
            return label(
                "Требуется LTI",
                "Для этого Guest требуется подтверждённая связь через LTI.",
                YELLOW,
            )
        if row["guestState"] == "present":
            return label(
                "Открыть задание", "Ожидает открытия задания через Moodle.", YELLOW
            )
        return label("Ждём Guest", "Ожидается подтверждение состояния Guest.", YELLOW)
    return label("Ждём готовность", "Ожидается подтверждение готовности ПК.", YELLOW)


def place_information(row, exam_id, *, compact=False, owner=False, manual=False):
    result = Text()
    if not compact:
        if computer := row.get("computerName"):
            result.append(f"Компьютер · {computer}\n")
        if admin := row.get("adminName"):
            result.append(f"Администратор · {admin}\n")
    connection, connection_color = connection_label(row)
    report, report_color = machine_report(row)
    result.append("Связь с ПК · ")
    result.append(connection, connection_color)
    if (
        not waiting_for_exam(row)
        and (age := row.get("connectionAgeSeconds")) is not None
    ):
        result.append(f" · {age} с назад" if age < 60 else f" · {age // 60} мин назад")
    result.append("\nОтчёт ПК · ")
    result.append(report, report_color)
    if reported_mode(row)[0] == "Обычный*":
        result.append(f"\n* {normal_note(row)}", CYAN)
    if reason := report_reason(row):
        result.append(f" · {reason}", RED)
    exam_place = row["assignedMode"] == "exam" and row["examId"] == exam_id
    if exam_place:
        result.append("\nГотовность ПК · ")
        result.append(
            "есть" if row["machineReady"] else "не подтверждена",
            GREEN if row["machineReady"] else YELLOW,
        )
    guest_separator = " · Guest · " if exam_place and compact else "\nGuest · "
    last_exit = visible_guest_exit(row, manual=manual)
    student = place_student(row, manual=manual)
    if row["guestState"] == "present":
        result.append(f"{guest_separator}открыт")
    elif row["guestState"] == "absent":
        state = "вышел" if last_exit and student else "отсутствует"
        result.append(f"{guest_separator}{state}")
    elif exam_place:
        result.append(f"{guest_separator}состояние неизвестно")
    if row["reportStatus"] not in ("blocked", "error"):
        result.append("\n")
        result.append(*place_guidance(row, exam_id, owner=owner, manual=manual))
    elif admission := admission_guidance(row):
        result.append(f"\nПрогноз E · {admission[0]}", CYAN)
    alert = row["alert"]
    if alert and (
        alert["current"]
        or (row["examId"] == exam_id and alert["status"] == "acknowledged")
    ):
        label, color = ALERT[alert["status"]]
        result.append("\n")
        result.append(f"Тревога · {label} · {alert_label(alert)}", color)
    if last_exit and (not compact or not (student and row.get("sessionStudent"))):
        label = "Прошлый выход" if compact else "Последний подтверждённый выход Guest"
        source = f"{MANUAL_STUDENT} · " if last_exit.get("source") != "lti" else ""
        result.append(f"\n{label} · {source}{last_exit['student']}")
        if not compact:
            result.append(f" · {last_exit['exitedUtc']}")
    if not compact:
        if owner and (support := row.get("support")):
            state = {
                "enabled": "включён",
                "disabled": "выключен",
                "not-configured": "не настроен",
                "unknown": "не подтверждён",
            }[support["autoLogon"]]
            ending = "" if support["fresh"] else " · отчёт устарел"
            result.append(
                f"\nWindows · {support['computerName']} · автовход {state}{ending}"
            )
            if fingerprint := support.get("sshFingerprint"):
                result.append(f"\nКлюч узла аварийного SSH · {fingerprint}")
        _, installation_color, installation = INSTALLATION[
            row["installation"]["status"]
        ]
        result.append("\n")
        result.append(installation, installation_color)
        version = row["installation"].get("version")
        if version:
            result.append(f" · {version[:12] if compact else version}")
    return result
