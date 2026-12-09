#!/usr/bin/env bash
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
