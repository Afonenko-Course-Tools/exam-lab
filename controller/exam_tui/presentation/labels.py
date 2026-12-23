"""Подписи, цвета и справка панели."""

import re

GREEN, YELLOW, RED, CYAN = "#145c3d", "#734800", "#912138", "#215973"


HEADING = "#153c56"


REPORT = {
    "pending": ("ожидает", YELLOW),
    "offline": ("нет свежего результата", YELLOW),
    "applied": ("применён", GREEN),
    "source-applied": ("применён", GREEN),
    "blocked": ("отказ", RED),
    "error": ("ошибка", RED),
    "overridden": ("локальный", CYAN),
}


CONNECTION = {
    "fresh": ("есть", GREEN),
    "stale": ("нет свежего опроса", RED),
    "never": ("первого опроса ещё не было", YELLOW),
}


CONNECTION_BRIEF = {"fresh": "Есть", "stale": "Нет", "never": "Ждём"}


GUEST_ISSUE = {
    "files-checking": (
        "Проверка файлов",
        "Проверка файлов. Дождитесь разрешения начать работу.",
        YELLOW,
    ),
    "files-unverified": (
        "Проверить файлы",
        "Ограничения доступа к файлам не подтверждены.",
        RED,
    ),
    "strict-guest-not-ready": (
        "Проверить защиту",
        "Защита Guest не подтверждена.",
        RED,
    ),
    "application-unverified": (
        "Проверить ПО",
        "В Guest обнаружено непроверенное приложение.",
        RED,
    ),
    "guest-browser-not-ready": ("Проверить браузер", "Браузер Guest не готов.", RED),
    "wazuh-not-running": ("Проверить Wazuh", "На ПК не запущена служба Wazuh.", RED),
    "guest-unconfirmed": (
        "Проверить Guest",
        "Состояние Guest не подтверждено.",
        YELLOW,
    ),
}


ALERT = {
    "received": ("Получена", RED),
    "shown": ("На экране", RED),
    "acknowledged": ("Снята", GREEN),
    "requested": ("Снимается", YELLOW),
    "expired": ("Просрочена", RED),
    "session-ended": ("Сеанс завершён", "dim"),
}


ALERT_REASON = {
    "control-signal": "контрольный сигнал",
    "canary-read": "чтение контрольного файла",
}


REPORT_REASON = {
    "full-not-ready": ("Нет допуска", "Полный режим недоступен"),
    "ordinary-session-present": (
        "Дождитесь выхода",
        "Обычный пользователь или администратор ещё не вышел из Windows",
    ),
    "guest-still-present": ("Проверить Guest", "Выход Guest не подтверждён Windows"),
    "autologon-restore-pending": (
        "Проверить автовход",
        "Обычный режим применён. Восстановление автовхода требует проверки",
    ),
    "machine-preflight-failed": ("Проверки ПК", "Проверки ПК завершились отказом"),
    "machine-apply-failed": ("Ошибка политик", "Не удалось применить политики ПК"),
    "local-action-failed": ("Ошибка режима", "Не удалось переключить режим"),
    "local-normal-incomplete": (
        "Снятие не заверш.",
        "Локальное снятие ограничений не завершено",
    ),
    "collection-stop-failed": ("Ошибка записи", "Не удалось остановить запись"),
}


MANUAL_STUDENT = "ФИО вручную"


IDENTITY_REFUSAL = {
    "conflict": (
        "Конфликт LTI",
        "Связь LTI для этого Guest противоречива. Проверьте вход студента.",
    ),
    "revoked": ("Связь отозвана", "Связь LTI для этого Guest отозвана."),
}


INSTALLATION = {
    "installed": ("✓", GREEN, "Установлен ожидаемый выпуск"),
    "other-release": ("≠", YELLOW, "Установлен другой выпуск"),
    "unconfirmed": ("?", YELLOW, "Нет свежего итогового отчёта"),
}


ASSIGNMENT_RESULT = {
    "pending": ("Назначение записано", YELLOW),
    "unchanged": ("Уже назначено", CYAN),
    "blocked": ("Отказ", RED),
}


SESSION_FIELDS = ("revision", "bootUtc", "guestSessionId")


FILE_TRACE_LABEL = "Экзамен с записью файлов"


REGULAR_LABEL = "Обычный экзамен"


FILE_TRACE_PREFIX = "file-trace-"


FILE_TRACE_ID = re.compile(FILE_TRACE_PREFIX + r"[A-Za-z0-9._-]{1,53}")


SELECTED_SCOPE = "strict-selected"


HELP = """↑ ↓  Выбрать место     Enter  Открыть действия на месте
Пробел  Отметить ПК     Esc  Снять все метки
A  Отметить ПК текущего экзамена
{start}     X  Закрыть допуск
E  Назначить выбранным ПК     N  Вернуть в обычный режим
Tab  Перейти к кнопкам   R  Обновить   F1  Справка   Q  Выйти
F5  Подтвердить действие   Esc  Отменить или закрыть
Работают обе раскладки. E / У — экзамен, N / Т — обычный режим.

Мышь выбирает строку и нажимает кнопки. Повторный щелчок по строке открывает её действия.
Команды применяются к отмеченным ПК или к выбранной строке.
После закрытия допуска ПК вернётся в обычный режим, когда агент подтвердит отсутствие Guest.
{admission}
ФИО поступают из подтверждённого входа Moodle LTI. Работы и оценки смотрите в PrairieLearn.
В колонке «Версия» ✓ означает ожидаемый выпуск по итоговому отчёту, ≠ — другой выпуск, ? — нет подтверждения.
Для снятия тревоги владелец подтверждает конкретное событие в действиях на месте."""

SELECTED_HELP = HELP.format(
    start="Первое E открывает допуск на 200 минут",
    admission="Подключаются только выбранные ПК. После перезагрузки назначьте ПК повторно.",
)
HELP = HELP.format(
    start="S  Начать 200 минут     B  Все готовые ПК",
    admission="Готовые ПК подключаются к начатому экзамену автоматически. После перезагрузки назначьте ПК явно.",
)
