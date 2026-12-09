#!/bin/sh
set -eu
if [ "$#" -ne 0 ]; then
    printf 'Запустите exam-lab-tui без аргументов.\n' >&2
    exit 2
fi
exec /usr/bin/sudo -n -u examowner -- /opt/exam-lab/controller/owner-tui-entry
