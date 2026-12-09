#!/usr/bin/env bash
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

if [[ $# != 1 || ! -f $1 || -L $1 || ! -s $1 ]]; then
    printf 'Использование: %s Open-ExamLabDiagnostics.cmd\n' "$0" >&2
    exit 2
fi
if [[ $(hostname -s) != exam-lab-pilot ]] || ! grep -Fq ' 10.135.250.231/16 ' <<<"$(ip -4 -o addr show)"; then
    printf 'Ожидалась VM exam-lab-pilot с адресом 10.135.250.231/16.\n' >&2
    exit 1
fi

source_dir=$(dirname -- "${BASH_SOURCE[0]}")
sudo -n bash "$script_dir/lib/publish_remote_access.sh" "$1" "$source_dir/../exam-lab-bootstrap-http.nginx.conf.example"
