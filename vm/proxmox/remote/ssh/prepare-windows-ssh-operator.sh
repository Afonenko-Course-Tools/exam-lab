#!/usr/bin/env bash
# Отдельная подготовка ключа оператора на VM. Закрытый ключ не покидает VM.
set -euo pipefail
umask 077
state_root=${XDG_STATE_HOME:-$HOME/.local/state}
[[ $state_root == /* ]] || { echo 'XDG_STATE_HOME должен быть абсолютным путём.' >&2; exit 1; }
operator_dir=$state_root/exam-lab/windows-ssh
private_key=$operator_dir/operator_ed25519
public_key=$private_key.pub
operator_uid=$(id -u)
reject_symlink_components() {
    local check_path=$1
    while [[ $check_path != / && -n $check_path ]]; do
        [[ ! -L $check_path ]] || { echo "Отказ: символьная ссылка в $check_path." >&2; return 1; }
        check_path=$(dirname -- "$check_path")
    done
}
check_owned_file() {
    local check_path=$1
    [[ -f $check_path && ! -L $check_path && $(stat -c %u -- "$check_path") == "$operator_uid" ]] || {
        echo "Отказ: чужой или неподходящий файл $check_path." >&2; return 1;
    }
}
reject_symlink_components "$operator_dir"
mkdir -p -m 700 -- "$operator_dir"
reject_symlink_components "$operator_dir"
[[ -d $operator_dir && $(stat -c %u -- "$operator_dir") == "$operator_uid" && $(stat -c %a -- "$operator_dir") == 700 ]] || {
    echo 'Отказ: каталог ключа должен принадлежать текущему пользователю и иметь права 0700.' >&2; exit 1;
}
lock_file=$operator_dir/.operator.lock
if [[ -e $lock_file || -L $lock_file ]]; then
    check_owned_file "$lock_file"
    [[ $(stat -c %a -- "$lock_file") == 600 ]] || { echo 'Небезопасные права файла блокировки.' >&2; exit 1; }
fi
exec 9>>"$lock_file"
flock -x 9
for operator_file in "$private_key" "$public_key"; do
    if [[ -e $operator_file || -L $operator_file ]]; then check_owned_file "$operator_file"; fi
done
work_dir=$(mktemp -d "$operator_dir/.prepare.XXXXXXXX")
trap 'rm -rf -- "$work_dir"' EXIT
if [[ ! -e $private_key ]]; then
    [[ ! -e $public_key ]] || { echo 'Найден только публичный ключ. Требуется отдельное исправление ключа оператора на VM.' >&2; exit 1; }
    ssh-keygen -q -t ed25519 -N '' -C 'ExamLab VM operator' -f "$work_dir/key"
    mv -- "$work_dir/key" "$private_key"
fi
[[ $(stat -c %a -- "$private_key") == 600 ]] || { echo 'Закрытый ключ должен иметь права 0600.' >&2; exit 1; }
if ! operator_public=$(ssh-keygen -y -P '' -f "$private_key" 2>/dev/null); then
    echo 'Существующий ключ оператора непригоден. Автоматическая замена запрещена; исправьте его отдельно на VM.' >&2
    exit 1
fi
[[ $operator_public == ssh-ed25519\ * && $operator_public != *$'\n'* ]] || {
    echo 'Существующий ключ оператора должен быть Ed25519.' >&2; exit 1;
}
printf '%s\n' "$operator_public" > "$work_dir/public"
# Публичная часть восстанавливается из исправной закрытой без смены пары.
if [[ ! -e $public_key ]] || ! cmp -s -- "$work_dir/public" "$public_key"; then
    mv -f -- "$work_dir/public" "$public_key"
fi
fingerprint=$(ssh-keygen -lf "$public_key" -E sha256 | awk '{print $2}')
printf 'Fingerprint: %s\nPublicKeyPath: %s\n' "$fingerprint" "$public_key"
