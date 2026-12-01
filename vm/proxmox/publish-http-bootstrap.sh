#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 ]]; then
    printf 'Использование: %s Start-ExamLab.cmd Check-ExamLab.cmd [СЕТЬ-WINDOWS-В-CIDR ...]\n' "$0" >&2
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
if (f"\$size = {len(data)}\r\n" not in check_text
        or f"\$expected = '{hashlib.sha256(data).hexdigest()}'\r\n" not in check_text
        or f"\$release = '{release}'\r\n" not in start_text):
    raise SystemExit('Сценарий Check, загрузчик и закреплённые хеши не совпадают.')
print(script)
PY
)
clients=$(python3 - "$@" <<'PY'
import ipaddress
import sys

try:
    networks = dict.fromkeys(map(ipaddress.IPv4Network, sys.argv[1:]))
except ValueError as exc:
    raise SystemExit(f'Некорректная сеть клиентов: {exc}') from exc
for network in networks:
    if not network.subnet_of(ipaddress.IPv4Network('10.0.0.0/8')):
        raise SystemExit('Ожидались сети клиентов пилота внутри 10.0.0.0/8.')
    print(network)
PY
)

destination=/srv/exam-lab-bootstrap
if [[ ! $clients ]]; then
    sudo -n systemctl is-active --quiet exam-lab-http-bootstrap.service
fi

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

if [[ ! $clients ]]; then
    printf 'Опубликовано: http://10.135.250.231/ и http://10.135.250.231/c\n'
    exit 0
fi

source_dir=$(dirname -- "${BASH_SOURCE[0]}")
sudo -n rm -rf -- "$work"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

awk -v clients="$clients" '
    /WINDOWS_CLIENT_NETWORKS/ {
        count = split(clients, networks, "\n")
        for (i = 1; i <= count; i++) print "        allow " networks[i] ";"
        next
    }
    { print }
' "$source_dir/exam-lab-bootstrap-http.nginx.conf.example" > "$work/nginx.conf"

sudo -n cat /etc/nftables.conf | awk -v clients="$clients" '
    /# exam-lab-http-bootstrap$/ { next }
    { print }
    /^[[:space:]]*chain allow_pilot \{$/ {
        count = split(clients, networks, "\n")
        for (i = 1; i <= count; i++) {
            print "    ip daddr 10.135.250.231 ip saddr " networks[i] " tcp dport 80 accept # exam-lab-http-bootstrap"
        }
        found++
    }
    END { if (found != 1) exit 1 }
' > "$work/nftables.conf"
sudo -n nft --check --file "$work/nftables.conf"
sudo -n nginx -c "$work/nginx.conf" -t

sudo -n install -d -o root -g root -m 0755 /etc/exam-lab-bootstrap
sudo -n install -o root -g root -m 0644 "$work/nginx.conf" /etc/exam-lab-bootstrap/nginx.conf.next
sudo -n mv -fT /etc/exam-lab-bootstrap/nginx.conf.next /etc/exam-lab-bootstrap/nginx.conf
sudo -n install -o root -g root -m 0644 "$source_dir/exam-lab-http-bootstrap.service" /etc/systemd/system/
sudo -n systemctl daemon-reload
sudo -n systemctl enable exam-lab-http-bootstrap.service
sudo -n systemctl reload-or-restart exam-lab-http-bootstrap.service

sudo -n install -o root -g root -m 0600 -- "$work/nftables.conf" /etc/nftables.conf.exam-lab-http
sudo -n nft --file /etc/nftables.conf.exam-lab-http
sudo -n mv -fT -- /etc/nftables.conf.exam-lab-http /etc/nftables.conf
printf 'Опубликовано: http://10.135.250.231/ и http://10.135.250.231/c для %s\n' "$clients"
