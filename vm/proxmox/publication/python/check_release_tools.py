"""Сверяет ZIP, входной PS1 и локальные инструменты без публикации или сети."""

import hashlib
from pathlib import Path
import re
import sys
from zipfile import ZipFile


def plain(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
        raise ValueError(f"Требуется непустой обычный файл: {path}")
    return path


def verify(bundle, entry, tools, manifest):
    source = plain(entry).read_text(encoding="utf-8-sig")
    with plain(bundle).open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if "'" + digest + "'" not in source:
        raise ValueError("ZIP не соответствует SHA-256 входного сценария")
    with ZipFile(bundle) as archive:
        if archive.testzip() is not None:
            raise ValueError("Повреждён ZIP выпуска")
        # Исторический entry содержал tool pins сам; новый читает отдельный файл.
        if "setup/Install-FromHttps.ps1" in archive.namelist():
            source = archive.read("setup/Install-FromHttps.ps1").decode("utf-8-sig")
    names = set()
    for line in plain(manifest).read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        name, version, origin = line.split("\t")
        if (
            not re.fullmatch(r"[A-Za-z0-9._-]+", name)
            or name in (".", "..")
            or name in names
            or not version
            or not (origin.startswith("https://") or origin == "-")
        ):
            raise ValueError(f"Недопустимый инструмент: {name}")
        names.add(name)
        with plain(tools / name).open("rb") as stream:
            pin = hashlib.file_digest(stream, "sha256").hexdigest()
        if not re.search(re.escape("'" + name + "'") + r"\s*=\s*'" + pin + "'", source):
            raise ValueError(f"Инструмент не соответствует SHA-256 выпуска: {name}")
    if not names:
        raise ValueError("Пустой список инструментов")


def main():
    try:
        verify(*map(Path, sys.argv[1:]))
    except (OSError, ValueError, KeyError) as error:
        raise SystemExit(str(error)) from None
    print("Проверены ZIP, входной сценарий и SHA-256 всех инструментов.")


if __name__ == "__main__":
    main()
