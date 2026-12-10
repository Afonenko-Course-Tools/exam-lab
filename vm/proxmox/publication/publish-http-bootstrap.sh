#!/usr/bin/env bash
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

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
payload=$(python3 "$script_dir/python/check_bootstrap_payload.py" "$launcher" "$check_launcher"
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
sudo -n bash "$script_dir/lib/publish_bootstrap.sh" "$destination" "$work" "${payload##*/}"

printf 'Опубликовано: http://10.135.250.231/ и http://10.135.250.231/c\n'
