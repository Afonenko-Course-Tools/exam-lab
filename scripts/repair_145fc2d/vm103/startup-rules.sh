#!/usr/bin/env bash
# VM103. Меняет только собственный файл в постоянном томе /var/ossec/etc.
# Остановка или перезапуск менеджера выполняется оператором отдельно.
set -euo pipefail
case "${1:-}" in stage|check|withdraw) ;; *) echo 'Ожидается stage, check или withdraw' >&2; exit 2;; esac
manager=exam-wazuh-vm103-wazuh.manager-1
xml="$(dirname "$0")/../exam-lab-startup-wazuh-rules.xml"
if [[ ! -f "$xml" ]]; then xml="$(dirname "$0")/exam-lab-startup-wazuh-rules.xml"; fi
digest=$(sha256sum "$xml" | cut -d' ' -f1)
sudo -n docker exec -i "$manager" sh -eu -c '
    action=$1
    digest=$2
    cd /var/ossec
    target=etc/rules/exam_lab_startup.xml
    test ! -L "$target"
    if test -f "$target"; then
        echo "$digest  $target" | sha256sum -c -
        if test "$action" = withdraw; then
            unlink "$target"
        fi
    elif test "$action" = stage; then
        umask 077
        temp=$(mktemp etc/.exam_lab_startup.XXXXXXXX)
        trap "unlink $temp" EXIT
        cat > "$temp"
        echo "$digest  $temp" | sha256sum -c -
        if grep -Eq "id=\"11061[2-7]\"" etc/rules/*.xml; then
            echo "Конфликт номеров правил" >&2
            exit 1
        fi
        chown root:wazuh "$temp"
        chmod 640 "$temp"
        ln "$temp" "$target"
        if ! bin/wazuh-analysisd -t || ! bin/wazuh-execd -t; then
            unlink "$target"
            exit 1
        fi
    elif test "$action" != withdraw; then
        echo "Не установлен $target" >&2
        exit 1
    fi
    bin/wazuh-analysisd -t
    bin/wazuh-execd -t
    if test "$action" = check; then
        status=$(bin/wazuh-control status || true)
        for daemon in wazuh-analysisd wazuh-remoted wazuh-execd; do
            echo "$status" | grep -F "$daemon is running..."
        done
    fi
' sh "$1" "$digest" < "$xml"
