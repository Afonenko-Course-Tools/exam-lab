import hashlib
import re
import sys
from pathlib import Path


def plain(path):
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        raise SystemExit(f"Требуется непустой обычный файл: {path}")
    return path.read_bytes()


launcher, check = map(Path, sys.argv[1:])
start_text = plain(launcher).decode("utf-8-sig")
check_text = plain(check).decode("utf-8-sig")
reference = re.search(
    r"(?m)^\$url = \[Uri\]'http://10\.135\.250\.231/c-release/(check-([0-9a-f]{40})\.ps1)'\r?$",
    check_text,
)
if not reference:
    raise SystemExit("В Check отсутствует ссылка на сценарий выпуска.")
name, release = reference.groups()
script = check.with_name(name)
data = plain(script)
if (
    f"$size = {len(data)}\r\n" not in check_text
    or f"$expected = '{hashlib.sha256(data).hexdigest()}'\r\n" not in check_text
    or f"$release = '{release}'\r\n" not in start_text
):
    raise SystemExit("Сценарий Check, загрузчик и закреплённые хеши не совпадают.")
print(script)
