#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 || ! -f $1 || -L $1 || ! -s $1 ]]; then
    printf 'Использование: %s Open-ExamLabDiagnostics.cmd\n' "$0" >&2
    exit 2
fi
if [[ $(hostname -s) != exam-lab-pilot ]] || ! grep -Fq ' 10.135.250.231/16 ' <<<"$(ip -4 -o addr show)"; then
    printf 'Ожидалась VM exam-lab-pilot с адресом 10.135.250.231/16.\n' >&2
    exit 1
fi

source_dir=$(dirname -- "${BASH_SOURCE[0]}")
sudo -n bash -s -- "$1" "$source_dir/exam-lab-bootstrap-http.nginx.conf.example" <<'SH'
set -euo pipefail
launcher=$1 template=$2
destination=/srv/exam-lab-bootstrap
config=/etc/exam-lab-bootstrap/nginx.conf
public="$destination/Open-ExamLabDiagnostics.cmd"
exec 9>"$destination/.publish.lock"
flock -x 9
systemctl is-active --quiet exam-lab-http-bootstrap.service
work=$(mktemp -d -- "$destination/.publish-access.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

for route in / /c; do
    curl --noproxy '*' -fsS "http://10.135.250.231$route" | sha256sum
done > "$work/other-before"
cp -- "$config" "$work/config-before"
if [[ -f $public ]]; then cp -- "$public" "$work/launcher-before"; fi
python3 - "$template" "$config" "$work/config" <<'PY'
import re
import sys
from pathlib import Path

template, current, output = map(Path, sys.argv[1:])
pattern = r"(?ms)^        location = /a \{\n.*?^        \}\n"
block = re.search(pattern, template.read_text()).group()
config = current.read_text()
if re.search(pattern, config):
    config = re.sub(pattern, lambda _: block, config, count=1)
else:
    fallback = "        location / { return 404; }"
    if config.count(fallback) != 1:
        raise SystemExit("Не найден однозначный завершающий маршрут HTTP bootstrap.")
    config = config.replace(fallback, block + "\n" + fallback)
output.write_text(config)
PY
nginx -t -c "$work/config"
install -o root -g root -m 0644 -- "$launcher" "$work/launcher"
mv -fT -- "$work/launcher" "$public"
if ! cmp -s -- "$work/config" "$config"; then
    install -o root -g root -m 0644 -- "$work/config" "$config.next"
    mv -fT -- "$config.next" "$config"
    needs_reload=1
else
    needs_reload=0
fi

verify_publication() {
    if [[ $needs_reload == 1 ]]; then
        systemctl reload exam-lab-http-bootstrap.service || return 1
    fi
    for route in / /c; do
        curl --noproxy '*' -fsS "http://10.135.250.231$route" | sha256sum || return 1
    done > "$work/other-after"
    cmp -s -- "$work/other-before" "$work/other-after" || return 1
    curl --noproxy '*' -fsS --retry 4 --retry-all-errors --retry-delay 1 \
        http://10.135.250.231/a -o "$work/served" || return 1
    cmp -s -- "$public" "$work/served"
}
if ! verify_publication; then
    if [[ -f $work/launcher-before ]]; then
        mv -fT -- "$work/launcher-before" "$public"
    else
        rm -- "$public"
    fi
    if [[ $needs_reload == 1 ]]; then
        install -o root -g root -m 0644 -- "$work/config-before" "$config.next"
        mv -fT -- "$config.next" "$config"
        systemctl reload exam-lab-http-bootstrap.service
    fi
    exit 1
fi
printf 'Опубликовано http://10.135.250.231/a\n'
sha256sum -- "$public"
SH
