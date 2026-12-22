#!/usr/bin/env bash
# Только одноразовый менеджер из имеющегося образа. Никаких подключений и томов рабочей системы.
set -euo pipefail
xml=$(dirname -- "$0")/exam-lab-startup-wazuh-rules.xml
{
    cat <<'SETUP'
set -eu
cd /var/ossec
cp -a data_tmp/exclusion/var/ossec/etc/internal_options.conf etc/
cp -ar data_tmp/exclusion/var/ossec/etc/lists/. etc/lists/
cat > etc/rules/exam_lab_startup.xml <<'RULES'
SETUP
    cat "$xml"
    cat <<'TEST'
RULES
chown root:wazuh etc/internal_options.conf etc/rules/exam_lab_startup.xml
chmod 640 etc/internal_options.conf etc/rules/exam_lab_startup.xml
trap 'grep -v WARNING logs/ossec.log | tail -10' EXIT
chown -R wazuh:wazuh etc/lists
bin/wazuh-db
bin/wazuh-analysisd -t
bin/wazuh-analysisd
python3 - <<'PY'
import time, socket, os, json
from pathlib import Path
for _ in range(50):
    if os.path.exists("queue/sockets/queue"):break
    time.sleep(.2)
time.sleep(2)
s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
for i in range(6103,6110):
    body={"Event":f"<Event><System><Provider Name='ExamLab-Alert'/><EventID>{i}</EventID><Level>4</Level><Keywords>0x80000000000000</Keywords><EventRecordID>{i}</EventRecordID><Channel>Application</Channel><Computer>TEST</Computer></System><EventData><Data>Synthetic</Data></EventData></Event>", "Message":"Synthetic"}
    s.sendto(b"f:EventChannel:"+json.dumps(body,separators=(',',':')).encode(),"queue/sockets/queue")
time.sleep(4)
alerts=[json.loads(line) for line in Path('logs/alerts/alerts.json').read_text().splitlines()]
print([(a['rule']['id'],a.get('decoder',{}).get('name'),a.get('data',{}).get('win',{}).get('system',{}).get('eventID')) for a in alerts][:15])
assert sorted((int(a['rule']['id']),int(a['data']['win']['system']['eventID'])) for a in alerts if 'exam_lab_startup' in a['rule']['groups'])==[(110612+i,6103+i) for i in range(6)]
PY
trap - EXIT
TEST
} | sudo -n docker run --pull=never -i --rm --network none --entrypoint /bin/sh wazuh/wazuh-manager:4.14.10 -s
