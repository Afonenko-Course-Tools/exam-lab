#!/bin/sh
set -eu

manager=exam-wazuh-vm103-wazuh.manager-1
network=exam-wazuh-vm103_default
address=$(/usr/bin/docker inspect --format "{{(index .NetworkSettings.Networks \"$network\").IPAddress}}" "$manager")
[ -n "$address" ]
exec /usr/lib/systemd/systemd-socket-proxyd --exit-idle-time=60s "$address:55000"
