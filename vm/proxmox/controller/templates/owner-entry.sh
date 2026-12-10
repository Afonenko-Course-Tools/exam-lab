#!/bin/sh
set -eu
[ "$#" -eq 0 ] || exit 2
root=/opt/exam-lab/controller
if ! { IFS= read -r exam && IFS= read -r trace_exam; } < "$root/owner-session"; then
    printf 'Настройки панели требуют проверки администратора.\n' >&2
    exit 1
fi
revision=$(/usr/bin/readlink -- "$root/current") || { printf 'Контроллер ещё не активирован.\n' >&2; exit 1; }
[ "${#revision}" -eq 40 ]
case $revision in *[!0-9a-f]*) exit 1 ;; esac
set -- /usr/bin/python3 -Es "$root/$revision/tui.py" \
    --socket /run/exam-lab-controller/teacher.sock --exam "$exam" --version "$revision"
if [ -n "$trace_exam" ]; then
    set -- "$@" --file-trace-exam "$trace_exam"
fi
exec /usr/bin/env -i PATH=/usr/bin:/bin LANG=C.UTF-8 TERM="${TERM:-xterm}" COLORTERM="${COLORTERM:-}" "$@"
