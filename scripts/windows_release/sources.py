"""Подготовка отдельных файлов выпуска без склейки PowerShell-библиотек."""

import hashlib
import posixpath
import re
from pathlib import PurePosixPath

from .layout import SOURCE_LOCATIONS

# Только буквальные ссылки; PowerShell при сборке не исполняется.
REFERENCE = re.compile(
    re.escape("Join-Path $PSScriptRoot '")
    + r"(?P<name>[A-Za-z0-9._/\\-]+\.(?:ps1(?:\.in)?|psm1|cs|cmd\.in))"
    + re.escape("'")
)
DESTINATIONS = {source: destination for destination, source in SOURCE_LOCATIONS.items()}


def source_path(path):
    """Отклоняет выход за дерево выбранных исходников."""
    path = PurePosixPath(posixpath.normpath(str(path).replace("\\", "/")))
    if (
        path.is_absolute()
        or path == PurePosixPath(".")
        or path == PurePosixPath("..")
        or ".." in path.parts
        or ":" in str(path)
        or "\x00" in str(path)
    ):
        raise ValueError(f"Путь исходника вне дерева проекта: {path}")
    return path


def account_source_hash(source):
    normalized = source.decode("utf-8-sig").replace("\r\n", "\n")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest().upper()


def prepare_source(path, read):
    """Читает файл и пересчитывает только буквальные пути в схему доставки."""
    source = source_path(SOURCE_LOCATIONS.get(str(path), str(path)))
    destination = source_path(DESTINATIONS.get(str(source), str(source)))
    data = read(str(source))
    if not str(source).endswith((".ps1", ".psm1", ".ps1.in")):
        return data
    text = data.decode("utf-8-sig")

    def reference(match):
        target = source_path(source.parent / match["name"].replace("\\", "/"))
        delivered = DESTINATIONS.get(str(target), str(target))
        relative = posixpath.relpath(delivered, str(destination.parent))
        return "Join-Path $PSScriptRoot '" + relative + "'"

    text = REFERENCE.sub(reference, text)
    # Хеши собственного кода никогда не закрепляются вручную в исходниках.
    if "@LOCAL_ACCOUNTS_SHA256@" in text:
        accounts = prepare_source("windows/accounts/ExamLab.LocalAccounts.ps1", read)
        text = text.replace("@LOCAL_ACCOUNTS_SHA256@", account_source_hash(accounts))
    if "@ALERT_RESPONSE_SHA256@" in text:
        response = read("windows/alert/exam-lab-alert.cmd")
        text = text.replace(
            "@ALERT_RESPONSE_SHA256@", hashlib.sha256(response).hexdigest().upper()
        )
    return text.encode("utf-8-sig" if data.startswith(b"\xef\xbb\xbf") else "utf-8")


def source_dependencies(path, read):
    """Перечисляет фиксированные локальные ресурсы одного исходника."""
    source = source_path(SOURCE_LOCATIONS.get(str(path), str(path)))
    data = read(str(source))
    if not str(source).endswith((".ps1", ".psm1", ".ps1.in")):
        return ()
    return tuple(
        source_path(source.parent / match["name"].replace("\\", "/"))
        for match in REFERENCE.finditer(data.decode("utf-8-sig"))
    )


def collect_sources(paths, read):
    """Возвращает отдельные файлы и их статические зависимости для ZIP."""
    result = {}
    visited = set()

    def visit(path, parents=()):
        source = source_path(SOURCE_LOCATIONS.get(str(path), str(path)))
        if source in parents:
            raise ValueError(
                "Цикл локальных зависимостей: "
                + " -> ".join(map(str, (*parents, source)))
            )
        if source in visited:
            return
        visited.add(source)
        destination = DESTINATIONS.get(str(source), str(source))
        result[destination] = prepare_source(str(source), read)
        for child in source_dependencies(str(source), read):
            visit(child, (*parents, source))

    for path in paths:
        visit(path)
    return result
