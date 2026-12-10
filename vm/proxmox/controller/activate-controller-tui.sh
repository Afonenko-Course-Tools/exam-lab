#!/usr/bin/env bash
# Переводит существующий контроллер VM 103 на отдельного системного пользователя.
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

valid_exam_id() {
    local LC_ALL=C
    [[ $1 =~ ^[A-Za-z0-9._-]{1,64}$ && $1 != file-trace-* ]]
}

usage() {
    printf 'Использование: %s ПОЛНАЯ-РЕВИЗИЯ [--automatic-lti-exam EXAM_ID] [--enable-lti-issuer] [--recovery-key-id SHA256]\n' "$0" >&2
    exit 2
}

[[ ${1:-} =~ ^[0-9a-f]{40}$ ]] || usage
revision=$1
shift
automatic_exam=
enable_lti_issuer=0
recovery_key_id=
while (( $# )); do
    case $1 in
        --automatic-lti-exam)
            if [[ $automatic_exam ]] || ! valid_exam_id "${2:-}"; then
                usage
            fi
            automatic_exam=$2
            shift 2 ;;
        --enable-lti-issuer)
            (( ! enable_lti_issuer )) || usage
            enable_lti_issuer=1
            shift ;;
        --recovery-key-id)
            [[ ! $recovery_key_id && ${2:-} =~ ^[0-9a-f]{64}$ ]] || usage
            recovery_key_id=$2
            shift 2 ;;
        *) usage ;;
    esac
done
if [[ $EUID != 0 || $(hostname -s) != exam-lab-pilot ]] ||
    ! grep -Fq ' 10.135.250.231/16 ' <<<"$(ip -4 -o addr show)"; then
    printf 'Требуется root на выделенной VM exam-lab-pilot с адресом 10.135.250.231/16.\n' >&2
    exit 1
fi

unit=exam-lab-pilot-controller-panel.service
unit_file=/etc/systemd/system/$unit
operator=examadmin
operator_home=$(getent passwd "$operator" | cut -d: -f6)
pilot_home=$operator_home/exam-lab-campaign
old_checkout=$pilot_home/git/exam-lab
old_controller=$old_checkout/controller/server.py
old_db=$pilot_home/state/controller/controller.sqlite3
old_token=$pilot_home/state/controller-tls/teacher-proxy-token
release_root=/opt/exam-lab/controller
code_dir=$release_root/$revision
current=$release_root/current
service_user=examcontroller
state=/var/lib/exam-lab-controller
lti_token=$state/lti-binding-token
lti_issuer=$state/lti-issuer
socket=/run/exam-lab-controller/teacher.sock
owner_uid=$(id -u examowner)

lock_dir=/run/exam-lab-controller-activation
if [[ ! -e $lock_dir && ! -L $lock_dir ]]; then
    mkdir -m 0700 -- "$lock_dir" || [[ -d $lock_dir ]]
fi
if [[ ! -d $lock_dir || -L $lock_dir || $(stat -c '%u:%a' "$lock_dir") != 0:700 ]]; then
    printf 'Требуется защищённый каталог блокировки активации.\n' >&2
    exit 1
fi
exec 9<"$lock_dir"
flock --exclusive 9

controller_ready() {
    systemctl is-active --quiet "$unit" &&
        [[ -S $socket && $(stat -c '%U:%a' "$socket") == "$service_user:666" ]] &&
        printf 'X-Exam-Teacher-Proxy: %s\n' "$(< "$state/teacher-proxy-token")" |
        curl --noproxy '*' --header @- --fail --silent --max-time 2 --output /dev/null \
            http://127.0.0.1:21651/exam/teacher/readiness || return 1
    [[ ! ${1:-} ]] || protected_post_ready /exam/internal/lti-binding || return 1
    [[ ${2:-0} == 0 ]] || protected_post_ready /exam/v1/lti-certificate || return 1
    [[ ! ${3:-} ]] || protected_post_ready /install/recovery-key
}

protected_post_ready() {
    local status
    status=$(curl --noproxy '*' --request POST --silent --max-time 2 --output /dev/null --write-out '%{http_code}' \
        "http://127.0.0.1:21651$1") && [[ $status == 401 ]]
}

wait_until_ready() {
    local attempt
    for ((attempt=0; attempt<30; attempt++)); do
        if controller_ready "$@"; then
            return 0
        fi
        sleep .2
    done
    printf 'Новый контроллер не подтвердил готовность.\n' >&2
    return 1
}

service_command() {
    printf '%s' "/usr/bin/python3 -Es $release_root/$1/server.py --db $state/controller.sqlite3 serve --teacher-proxy-token-file $state/teacher-proxy-token --teacher-socket $socket --teacher-version $1 --owner-uid $owner_uid"
    if [[ ${2:-} ]]; then
        printf ' --lti-binding-token-file %s --automatic-lti-exam=%s' "$lti_token" "$2"
    fi
    if [[ ${3:-0} == 1 ]]; then
        printf ' --lti-issuer-directory %s' "$lti_issuer"
    fi
    if [[ ${4:-} ]]; then
        printf ' --recovery-key-id=%s' "$4"
    fi
}

read_service_options() {
    local command prefix arguments candidate='' issuer=0 key=''
    command=$(systemctl show -p ExecStart --value "$unit") || return 1
    prefix="argv[]=$(service_command "$1")"
    [[ $command == *"$prefix"* ]] || return 1
    arguments=${command#*"$prefix"}
    arguments=${arguments%% ;*}
    if [[ $arguments == *' --recovery-key-id='* ]]; then
        key=${arguments##* --recovery-key-id=}
        [[ $key =~ ^[0-9a-f]{64}$ ]] || return 1
        arguments=${arguments%" --recovery-key-id=$key"}
    fi
    if [[ $arguments ]]; then
        prefix=" --lti-binding-token-file $lti_token --automatic-lti-exam="
        [[ $arguments == "$prefix"* ]] || return 1
        candidate=${arguments#"$prefix"}
        if [[ $candidate == *" --lti-issuer-directory $lti_issuer" ]]; then
            candidate=${candidate%" --lti-issuer-directory $lti_issuer"}
            issuer=1
        fi
        valid_exam_id "$candidate" || return 1
    fi
    [[ $command == *"argv[]=$(service_command "$1" "$candidate" "$issuer" "$key") ;"* ]] || return 1
    printf '%s|%s|%s\n' "$candidate" "$issuer" "$key"
}

service_configuration_clean() {
    local reload dropins
    reload=$(systemctl show -p NeedDaemonReload --value "$unit") &&
        dropins=$(systemctl show -p DropInPaths --value "$unit") && [[ $reload == no && ! $dropins ]]
}

write_unit() {
    /usr/bin/python3 "$script_dir/python/render_controller_unit.py" \
        "$script_dir/templates/controller.service.in" "$service_user" \
        "$(service_command "$revision" "$automatic_exam" "$enable_lti_issuer" "$recovery_key_id")" "$1"
    chmod 0644 "$1"
}

finish_rotation() {
    local rc=$?
    set +e
    if (( restore_previous )); then
        systemctl stop "$unit"
        if (( replaced_link )); then
            mv -fT -- "$link_stage/previous" "$current"
        fi
        if mv -fT -- "$rotation_stage/previous" "$unit_file" && systemctl daemon-reload &&
            systemctl start "$unit" && wait_until_ready "$previous_exam" "$previous_issuer" "$previous_recovery"; then
            printf 'Восстановлен запуск контроллера выпуска %s.\n' "$previous" >&2
        else
            printf 'Запуск прежнего контроллера требует проверки. Рабочая БД сохранена в %s.\n' "$state" >&2
        fi
    fi
    rm -rf -- "$rotation_stage" "$link_stage"
    exit "$rc"
}

for target in /opt/exam-lab "$release_root" "$code_dir"; do
    if [[ ! -d $target || -L $target || $(stat -c '%u:%a' "$target") != 0:755 ]]; then
        printf 'Ожидался каталог кода root с режимом 0755: %s\n' "$target" >&2
        exit 1
    fi
done
files=(server.py tui.py)
for package in exam_controller exam_tui; do
    directory=$code_dir/$package
    if [[ ! -d $directory || -L $directory || ! -s $directory/__init__.py ||
        $(stat -c '%u:%a' "$directory") != 0:755 ]] ||
        [[ -n $(find "$directory" -mindepth 1 \( \( ! -type d -a ! -type f \) -o ! -user root -o -perm /022 \) -print -quit) ]]; then
        printf 'Ожидался защищённый пакет Python root: %s\n' "$directory" >&2
        exit 1
    fi
    if [[ -n $(find "$directory" -type d ! -perm 0755 -print -quit) ]] ||
        [[ -n $(find "$directory" -type f ! -perm 0644 -print -quit) ]]; then
        printf 'Неверные права вложенных ресурсов Python: %s\n' "$directory" >&2
        exit 1
    fi
    while IFS= read -r -d '' source; do
        files+=("${source#"$code_dir/"}")
    done < <(find "$directory" -type f -print0 | sort -z)
done
for file in "${files[@]}"; do
    target=$code_dir/$file
    if [[ ! -f $target || -L $target || $(stat -c '%u:%a' "$target") != 0:644 ]]; then
        printf 'Ожидался файл кода root с режимом 0644: %s\n' "$target" >&2
        exit 1
    fi
done

if [[ -L $current ]]; then
    previous=$(readlink -- "$current")
    if [[ ! $previous =~ ^[0-9a-f]{40}$ || $(stat -c '%u' "$current") != 0 ||
        ! -f $unit_file || -L $unit_file || $(stat -c '%u:%a' "$unit_file") != 0:644 ||
        ! -d $state || -L $state || $(stat -c '%U:%a' "$state") != "$service_user:700" ||
        ! -s $state/controller.sqlite3 || -L $state/controller.sqlite3 ||
        $(systemctl show -p FragmentPath --value "$unit") != "$unit_file" ||
        $(systemctl show -p User --value "$unit") != "$service_user" ]] ||
        ! service_configuration_clean || ! previous_options=$(read_service_options "$previous"); then
        printf 'Активная конфигурация контроллера требует проверки администратора.\n' >&2
        exit 1
    fi
    IFS='|' read -r previous_exam previous_issuer previous_recovery <<< "$previous_options"
    automatic_exam=${automatic_exam:-$previous_exam}
    if [[ $previous_recovery && $recovery_key_id && $previous_recovery != "$recovery_key_id" ]]; then
        printf 'Активный ключ хранения менять через обычную активацию выпуска нельзя.\n' >&2
        exit 1
    fi
    recovery_key_id=${recovery_key_id:-$previous_recovery}
    if (( previous_issuer )); then
        enable_lti_issuer=1
    fi
    if [[ $automatic_exam ]] && { [[ ! -s $lti_token || ! -f $lti_token || -L $lti_token ]] ||
        [[ ! $(stat -c '%U:%a' "$lti_token") =~ ^${service_user}:(400|600)$ ]]; }; then
        printf 'Требуется защищённый файл секрета LTI %s.\n' "$lti_token" >&2
        exit 1
    fi
    if (( enable_lti_issuer )) && { [[ ! $automatic_exam || ! -d $lti_issuer || -L $lti_issuer ]] ||
        [[ $(stat -c '%U:%a' "$lti_issuer") != "$service_user:700" ]]; }; then
        printf 'Для выдачи сертификатов требуются выбранный экзамен LTI и защищённый каталог %s.\n' "$lti_issuer" >&2
        exit 1
    fi
    systemctl start "$unit"
    wait_until_ready "$previous_exam" "$previous_issuer" "$previous_recovery"
    if [[ $previous == "$revision" && $previous_exam == "$automatic_exam" && $previous_issuer == "$enable_lti_issuer" &&
        $previous_recovery == "$recovery_key_id" ]]; then
        printf 'Контроллер выпуска %s уже активирован.\n' "$revision"
        exit 0
    fi

    rotation_stage=$(mktemp -d /etc/systemd/system/.exam-lab-controller-rotate.XXXXXXXX)
    link_stage=$(mktemp -d "$release_root/.current.XXXXXXXX")
    restore_previous=0
    replaced_link=0
    trap finish_rotation EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    cp --preserve=mode,ownership -- "$unit_file" "$rotation_stage/previous"
    write_unit "$rotation_stage/next"
    ln -sT -- "$previous" "$link_stage/previous"
    ln -sT -- "$revision" "$link_stage/next"
    restore_previous=1
    systemctl stop "$unit"
    mv -fT -- "$rotation_stage/next" "$unit_file"
    systemctl daemon-reload
    if ! service_configuration_clean || ! active_options=$(read_service_options "$revision") ||
        [[ $active_options != "$automatic_exam|$enable_lti_issuer|$recovery_key_id" ]]; then
        printf 'systemd не принял параметры нового выпуска контроллера.\n' >&2
        exit 1
    fi
    systemctl start "$unit"
    wait_until_ready "$automatic_exam" "$enable_lti_issuer" "$recovery_key_id"
    replaced_link=1
    mv -fT -- "$link_stage/next" "$current"
    restore_previous=0
    printf 'Контроллер переключён на выпуск %s, рабочая БД %s.\n' "$revision" "$state/controller.sqlite3"
    exit 0
fi

if [[ $automatic_exam || $enable_lti_issuer == 1 || $recovery_key_id ]]; then
    printf 'Сначала активируйте отдельную службу контроллера.\n' >&2
    exit 1
fi

for target in "$state" "$current" "$unit_file"; do
    if [[ -e $target || -L $target ]]; then
        printf 'Путь требует проверки администратора перед переключением: %s\n' "$target" >&2
        exit 1
    fi
done
for target in "$old_db" "$old_token" "$old_controller"; do
    [[ -s $target && -f $target && ! -L $target ]]
done
[[ $owner_uid != "$(id -u "$operator")" ]]
old_gid=$(id -g "$operator")
old_args=(/usr/bin/python3 "$old_controller" --db "$old_db" serve --teacher-proxy-token-file "$old_token")
if ! systemctl is-active --quiet "$unit" ||
    [[ $(systemctl show -p FragmentPath --value "$unit") != "/run/systemd/transient/$unit" ]] ||
    [[ $(systemctl show -p User --value "$unit") != "$(id -u "$operator")" ]] ||
    [[ $(systemctl show -p Group --value "$unit") != "$old_gid" ]] ||
    [[ $(systemctl show -p WorkingDirectory --value "$unit") != "$old_checkout" ]] ||
    [[ $(systemctl show -p ExecStart --value "$unit") != *"argv[]=${old_args[*]} ;"* ]]; then
    printf 'Исходная systemd-служба контроллера отличается от ожидаемой.\n' >&2
    exit 1
fi

if ! getent passwd "$service_user" >/dev/null; then
    useradd --system --user-group --home-dir "$state" --no-create-home --shell /usr/sbin/nologin "$service_user"
fi
IFS=: read -r _ _ service_uid service_gid _ service_home service_shell < <(getent passwd "$service_user")
if [[ $service_uid == 0 || $service_uid == "$owner_uid" || $service_uid == "$(id -u "$operator")" ||
    $service_home != "$state" || $service_shell != /usr/sbin/nologin ||
    $(id -gn "$service_user") != "$service_user" || $(id -G "$service_user") != "$service_gid" ]]; then
    printf 'Системная учётная запись %s требует проверки администратора.\n' "$service_user" >&2
    exit 1
fi

state_stage=$(mktemp -d /var/lib/.exam-lab-controller.XXXXXXXX)
unit_stage=
restore_old=0
new_unit=0
new_state=0
new_link=0
wait_for_unloaded() {
    local attempt
    for ((attempt=0; attempt<50; attempt++)); do
        if [[ $(systemctl show -p LoadState --value "$unit") == not-found ]]; then
            return 0
        fi
        sleep .1
    done
    return 1
}

finish() {
    local rc=$?
    set +e
    if (( restore_old )); then
        if (( new_link )); then rm -- "$current"; fi
        if (( new_unit )); then
            systemctl stop "$unit"
            systemctl disable "$unit"
            rm -- "$unit_file"
            systemctl daemon-reload
            systemctl reset-failed "$unit" 2>/dev/null
        fi
        if (( new_state )); then
            failed_state=$(mktemp -d /var/lib/.exam-lab-controller-not-active.XXXXXXXX)
            if [[ $failed_state ]] && rmdir -- "$failed_state" && mv -T -- "$state" "$failed_state"; then
                printf 'Состояние неактивированного контроллера сохранено в %s.\n' "$failed_state" >&2
            else
                printf 'Состояние неактивированного контроллера осталось в %s.\n' "$state" >&2
            fi
        fi
        if ! systemctl is-active --quiet "$unit"; then
            if wait_for_unloaded && systemd-run --collect --unit "$unit" --uid "$(id -u "$operator")" \
                --gid "$old_gid" --working-directory "$old_checkout" "${old_args[@]}"; then
                printf 'Восстановлен запуск прежнего контроллера.\n' >&2
            else
                printf 'Прежний контроллер требует ручного запуска. База сохранена в %s.\n' "$old_db" >&2
            fi
        fi
    fi
    rm -rf -- "$state_stage"
    if [[ $unit_stage ]]; then rm -f -- "$unit_stage"; fi
    exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

unit_stage=$(mktemp /etc/systemd/system/.exam-lab-controller.XXXXXXXX)
write_unit "$unit_stage"

restore_old=1
systemctl stop "$unit"
wait_for_unloaded
/usr/bin/python3 "$script_dir/python/backup_sqlite.py" "$old_db" "$state_stage/controller.sqlite3"
install -o "$service_user" -g "$service_user" -m 0600 "$old_token" "$state_stage/teacher-proxy-token"
chown -- "$service_user:$service_user" "$state_stage" "$state_stage/controller.sqlite3"
chmod 0700 "$state_stage"
chmod 0600 "$state_stage/controller.sqlite3"
mv -T -- "$state_stage" "$state"
new_state=1
mv -T -- "$unit_stage" "$unit_file"
new_unit=1
systemctl daemon-reload
systemctl start "$unit"
wait_until_ready
systemctl enable "$unit"
ln -sT -- "$revision" "$current"
new_link=1
restore_old=0
printf 'Контроллер выпуска %s запущен с БД %s.\n' "$revision" "$state/controller.sqlite3"
