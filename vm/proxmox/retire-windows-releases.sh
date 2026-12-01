#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 || ! $1 =~ ^[0-9a-f]{40}$ ]]; then
    printf 'Использование: %s РЕВИЗИЯ-ДЕЙСТВУЮЩЕГО-ВЫПУСКА\n' "$0" >&2
    exit 2
fi
if [[ $(hostname -s) != exam-lab-pilot ]] || ! grep -Fq ' 10.135.250.231/16 ' <<<"$(ip -4 -o addr show)"; then
    printf 'Ожидалась выделенная VM exam-lab-pilot с адресом 10.135.250.231/16.\n' >&2
    exit 1
fi

revision=$1
http=/srv/exam-lab-bootstrap
https=/srv/exam-lab-release
exec 8>"$https/.publish.lock" 9>"$http/.publish.lock"
flock -x 8
flock -x 9

grep -Fq "\$release = '$revision'" "$http/Start-ExamLab.cmd"
grep -Fq "/c-release/check-$revision.ps1'" "$http/Check-ExamLab.cmd"
for path in "$http/c-release/check-$revision.ps1" "$https/exam-lab-$revision.ps1" "$https/exam-lab-$revision.zip"; do
    [[ -s $path && -f $path && ! -L $path ]]
done
[[ -d $https/exam-lab-$revision/tools && ! -L $https/exam-lab-$revision ]]

umask 077
archive=$(mktemp -d /var/backups/exam-lab-release.XXXXXXXX)
mkdir "$archive/http" "$archive/check" "$archive/https"
shopt -s nullglob
for path in "$http"/check-* "$http/Start-ExamLab-debug.cmd"; do
    name=${path##*/}
    if [[ -e $path || -L $path ]]; then
        if [[ $name =~ ^check-[0-9a-f]{40}\.(ps1|cmd)$ || $name == Start-ExamLab-debug.cmd ]]; then
            mv -T -- "$path" "$archive/http/$name"
        fi
    fi
done
for path in "$http"/c-release/check-*.ps1; do
    name=${path##*/}
    if [[ $name =~ ^check-([0-9a-f]{40})\.ps1$ && ${BASH_REMATCH[1]} != "$revision" ]]; then
        mv -T -- "$path" "$archive/check/$name"
    fi
done
for path in "$https"/exam-lab-*; do
    name=${path##*/}
    if [[ $name =~ ^exam-lab-([0-9a-f]{40})(\.(ps1|zip))?$ && ${BASH_REMATCH[1]} != "$revision" ]]; then
        mv -T -- "$path" "$archive/https/$name"
    fi
done
printf 'Прежние комплекты сняты с публикации. Архив: %s\n' "$archive"
