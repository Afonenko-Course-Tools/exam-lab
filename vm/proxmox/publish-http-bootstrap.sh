#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    printf 'Использование: %s Start-ExamLab.cmd Check-ExamLab.cmd\n' "$0" >&2
    exit 2
fi
if [[ $(hostname -s) != exam-lab-pilot ]] || ! grep -Fq ' 10.135.250.231/16 ' <<<"$(ip -4 -o addr show)"; then
    printf 'Ожидалась выделенная VM exam-lab-pilot с адресом 10.135.250.231/16.\n' >&2
    exit 1
fi

launcher=$1
check_launcher=$2
shift 2
payload=$(python3 - "$launcher" "$check_launcher" <<'PY'
import hashlib
import re
import sys
from pathlib import Path

def plain(path):
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        raise SystemExit(f'Требуется непустой обычный файл: {path}')
    return path.read_bytes()

launcher, check = map(Path, sys.argv[1:])
start_text = plain(launcher).decode('utf-8-sig')
check_text = plain(check).decode('utf-8-sig')
reference = re.search(
    r"(?m)^\$url = \[Uri\]'http://10\.135\.250\.231/c-release/(check-([0-9a-f]{40})\.ps1)'\r?$",
    check_text,
)
if not reference:
    raise SystemExit('В Check отсутствует ссылка на сценарий выпуска.')
name, release = reference.groups()
script = check.with_name(name)
data = plain(script)
if (f"$size = {len(data)}\r\n" not in check_text
        or f"$expected = '{hashlib.sha256(data).hexdigest()}'\r\n" not in check_text
        or f"$release = '{release}'\r\n" not in start_text):
    raise SystemExit('Сценарий Check, загрузчик и закреплённые хеши не совпадают.')
print(script)
PY
)
# Настройка сети принадлежит отдельной серверной конфигурации. Публикация
# артефактов не переписывает nginx, nftables или перечень клиентских сетей.
sudo -n systemctl is-active --quiet exam-lab-http-bootstrap.service

destination=/srv/exam-lab-bootstrap

sudo -n install -d -o root -g root -m 0755 -- "$destination/c-release"
work=$(sudo -n mktemp -d -- "$destination/.publish.XXXXXXXX")
trap 'sudo -n rm -rf -- "$work"' EXIT

sudo -n install -o root -g root -m 0644 -- "$payload" "$work/${payload##*/}"
sudo -n install -o root -g root -m 0644 -- "$launcher" "$work/Start-ExamLab.cmd"
sudo -n install -o root -g root -m 0644 -- "$check_launcher" "$work/Check-ExamLab.cmd"
sudo -n bash -s -- "$destination" "$work" "${payload##*/}" <<'SH'
set -euo pipefail
destination=$1 stage=$2 name=$3
exec 9>"$destination/.publish.lock"
flock -x 9
target="$destination/c-release/$name"
if [[ -e $target || -L $target ]]; then
    [[ -f $target && ! -L $target ]] && cmp -s -- "$stage/$name" "$target"
else
    mv -T -- "$stage/$name" "$target"
fi
mv -fT -- "$stage/Start-ExamLab.cmd" "$destination/Start-ExamLab.cmd"
mv -fT -- "$stage/Check-ExamLab.cmd" "$destination/Check-ExamLab.cmd"
SH

printf 'Опубликовано: http://10.135.250.231/ и http://10.135.250.231/c\n'
