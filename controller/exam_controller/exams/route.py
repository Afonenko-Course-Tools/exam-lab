"""Проверка свежего решения владельцев Moodle, Gateway и PrairieLearn без зачисления."""

import json
import os
import stat
from datetime import timedelta

from exam_controller.persistence.database import private_directory
from exam_controller.contracts.constants import READINESS_TIMEOUT
from exam_controller.contracts.validation import iso_utc, parse_utc, unique_keys, valid_utc

ACK_SECONDS = 90
WINDOW_MINUTES = 200


def read_route(directory, scope):
    # Только из закрытого каталога контроллера. Не ждать сеть под блокировкой SQLite.
    if not private_directory(directory.lstat()):
        raise ValueError
    with open(directory / f"{scope}.json", "rb", opener=lambda p, flags: os.open(
        p, flags | os.O_NOFOLLOW | os.O_NONBLOCK
    )) as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_size > 1024 * 1024):
            raise ValueError
        return json.load(stream, object_pairs_hook=unique_keys)


def evaluate_route(data, scope, now, end, uid=None):
    if (data["examId"] != scope or not valid_utc(data["observedUtc"])
            or not 0 <= (now - parse_utc(data["observedUtc"])).total_seconds() < READINESS_TIMEOUT):
        return False, "Проверка маршрута устарела или относится к другому экзамену"
    if not isinstance(data["revision"], str) or not data["revision"] or data["revision"] != data["checkedRevision"]:
        return False, "После импорта курса требуется новая проверка"
    if data["target"] != data["checkedTarget"] or not all(
        isinstance(data["target"][key], str) and data["target"][key]
        for key in ("courseInstance", "assessment", "activity")
    ):
        return False, "Не совпадают элемент Moodle, курс или задание"
    if data["squid"] != {"tls": True, "login": 200, "activity": 303, "root": 403} or data["squid"]["tls"] is not True:
        return False, "Не подтверждены TLS и переход через Squid"
    gateway = data["gateway"]
    if (gateway["tls"] is not True or gateway["jwks"] != 200
            or type(gateway["keys"]) is not int or gateway["keys"] < 1):
        return False, "Gateway не подтвердил ключи Moodle"
    if (gateway["request"], gateway["ack"], gateway["nginx"], gateway["lifetime"]) != (2, ACK_SECONDS, 100, 120):
        return False, "Не согласованы сроки Gateway и Nginx"
    if data["bridgeReady"] is not True:
        return False, "Нет подтверждения доступности Bridge"
    if not isinstance(data["participants"], dict) or data["completeRoster"] is not True:
        return False, "Неполные сведения о доступе участников"
    person = data["participants"].get(uid, {}) if uid else {}
    if not isinstance(person, dict) or (uid in data["participants"] and type(person["joined"]) is not bool):
        raise ValueError
    deadlines = {"публикация курса": data["publication"]}
    if not person.get("joined"):
        if person and person["enrollmentAllowed"] is not True:
            return False, "Для участника запрещено зачисление"
        if (person["organizationAllowed"] if person else data["organizationAllowed"]) is not True:
            return False, "Самозачисление ограничено организацией"
        deadlines["самозачисление"] = data["enrollment"]
    # Никто не может расширить общее окно задания.
    deadlines["сдача задания"] = data["assessment"]
    if data["assessment"]["accessAllowed"] is not True:
        return False, "Задание недоступно"
    individual = uid in data["participants"]
    rule = person["assessment"] if individual else data["assessment"]
    if rule["accessAllowed"] is not True:
        return False, "PrairieLearn не подтвердил право сдачи"
    if type(rule["attemptsLeft"]) is not int or rule["attemptsLeft"] < 0:
        raise ValueError
    if type(rule["canResume"]) is not bool:
        raise ValueError
    if not rule["attemptsLeft"] and not (individual and rule["canResume"]):
        return False, "Нет доступных попыток"
    deadlines["личный срок сдачи" if individual else "сдача задания"] = rule
    for name, window in deadlines.items():
        if not valid_utc(window["from"]) or not valid_utc(window["until"]):
            raise ValueError
        if parse_utc(window["from"]) > now:
            return False, f"Доступ ещё не открыт · {name}"
    name = min(deadlines, key=lambda key: deadlines[key]["until"])
    limit = deadlines[name]["until"]
    return limit >= iso_utc(end), f"{name} до {limit}"


def request_probe(directory, now):
    # Отдельная служба обновляет результат только при использовании панели или входе.
    try:
        marker = directory / "requested"
        if private_directory(directory.lstat()) and (not marker.exists() or
                now.timestamp() - marker.lstat().st_mtime > 10):
            fd = os.open(marker, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            try:
                if stat.S_ISREG(os.fstat(fd).st_mode):
                    os.utime(fd)
            finally:
                os.close(fd)
    except OSError:
        pass


def route_decision(directory, scope, now, ends_utc=None, uid=None, *, request=True):
    if request:
        request_probe(directory, now)
    end = parse_utc(ends_utc) if ends_utc else now + timedelta(minutes=WINDOW_MINUTES)
    try:
        allowed, detail = evaluate_route(read_route(directory, scope), scope, now, end, uid)
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        allowed, detail = False, "Нет полного свежего отчёта Moodle → PrairieLearn"
    return {"ready": allowed, "code": "route-ready" if allowed else "route-blocked",
            "reason": detail, "action": "Проверьте допуск Moodle → PrairieLearn. " + detail}
