"""Проверка выбранных мест на выделенном сервере 505-13. Вне обработки запросов."""
from datetime import datetime
import inspect
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from exam_controller.application import route_check as checks
from exam_controller.contracts import clock
from exam_controller.contracts.validation import iso_utc
from exam_controller.exams.route import route_decision
from exam_controller.persistence.database import private_directory

SCOPE = "strict-selected"
ROUTES = Path("/var/lib/exam-lab-controller/routes")
STATE = Path("/home/examadmin/exam-lab-campaign/state/exam")
REVISION = "c387f345-c72f-4f0c-9cf7-60be27aa5d05/e6320c1d-ee7a-43b3-9713-332f91acec18/7"
MOODLE = "https://edurfe.bsu.by"
ACTIVITY = MOODLE + "/mod/lti/view.php?id=23661"
TARGET = dict(courseInstance="physical-50513", assessment="finish-proof", activity=ACTIVITY)


def utc(value):
    dt = datetime.fromisoformat(value)
    if not dt.tzinfo:
        raise ValueError("Нет часового пояса")
    return iso_utc(dt)


def export(raw):
    policy = raw["policy"]
    rule = {"from": utc(policy["released"]), "until": utc(policy["due"]),
            "accessAllowed": True, "attemptsLeft": 1, "canResume": False}
    people = {}
    for person in raw["people"]:
        uid, used = person["uid"], person["attempts"]
        if not uid or uid in people or used not in (0, 1) or person["joined"] is not True:
            raise ValueError("Неоднозначная история попыток")
        people[uid] = dict(joined=True, assessment=dict(rule, attemptsLeft=1-used, canResume=person["resume"]))
    return dict(observedUtc=utc(raw["observed"]), revision=policy["revision"], checkedRevision=REVISION,
                examId=SCOPE, checkedTarget=TARGET, organizationAllowed=True, completeRoster=True,
                target=dict(courseInstance=policy["short_name"], assessment=policy["tid"], activity=ACTIVITY),
                publication={"from": utc(policy["start_at"]), "until": utc(policy["end_at"])},
                enrollment={"from": utc(policy["start_at"]), "until": utc(policy["enroll_end"])},
                assessment=rule, participants=people)


def container(name, *args, data=""):
    return subprocess.run(["docker", "exec", "-i", f"exam-fixture-server-{name}-1", *args],
                          input=data, text=True, capture_output=True, check=True, timeout=12).stdout


def observe():
    # Выполняем только локальный исходный код проверки внутри доверенной сети Gateway.
    source = "import http.client,json,ssl,ast,re\nfrom urllib.parse import urlsplit\nfrom pathlib import Path\n"
    source += "from gateway import binding,store\nfrom gateway.contracts import Jwks\n"
    source += "def unique_keys(items):\n if len(dict(items))!=len(items): raise ValueError()\n return dict(items)\n"
    source += "".join(inspect.getsource(fn) for fn in
                      (checks.get, checks.key_count, checks.bridge_ready, checks.constants))
    source += """
d=json.load(open('/run/config/runtime.json'))['courses']['java-semester-one']
r=d['registration']
if (d['instance']!='physical-50513' or d['courseKey']!='java-physical-exam-pilot'
    or d['examAudit']['examId']!='strict-selected' or 'catalog' not in d['examAudit']['activities']
    or d['examBinding']['required'] is not True or r['issuer']!='https://edurfe.bsu.by'
    or r['activities']['catalog']['resourceLinkId']!='54'
    or r['jwksUrl']!=r['issuer']+'/mod/lti/certs.php'): raise ValueError()
status,body=get(r['jwksUrl'],d['caFile'])
print(json.dumps(dict(jwks=status,keys=key_count(body),tls=True,bridge=bridge_ready(),
                      ack=binding.ACK_TIMEOUT,request=binding.TIMEOUT,lifetime=store.ADMISSION_TTL)))
"""
    gateway = json.loads(container("gateway", "python", "-B", "-", data=source))
    config = container("proxy", "cat", "/etc/nginx/exam/nginx.conf")
    gateway["nginx"] = checks.nginx_timeout(config)
    squid = {key: checks.get(url, str(STATE / "squid-ca.pem"), ("10.135.250.231", 21680))[0]
             for key, url in (("login", MOODLE + "/login/index.php"), ("activity", ACTIVITY), ("root", MOODLE + "/"))}
    raw = container("pl", "psql", "-X", "-U", "postgres", "-d", "postgres", "-Atq", "-v", "ON_ERROR_STOP=1",
                    data=Path(__file__).with_name("pilot.sql").read_text())
    return dict(export(json.loads(raw)), bridgeReady=gateway.pop("bridge"), gateway=gateway,
                squid=dict(squid, tls=True))


def record(data):
    if not private_directory(ROUTES.lstat()):
        raise ValueError("Требуется закрытый каталог контроллера")
    path = ROUTES / (SCOPE + ".json")
    if data is None:
        path.unlink(missing_ok=True)
        return
    with tempfile.NamedTemporaryFile(dir=ROUTES, delete=False, mode="w") as stream:
        json.dump(data, stream, allow_nan=False)
    Path(stream.name).replace(path)
    print(route_decision(ROUTES, SCOPE, clock.utc_now(), request=False)["reason"])


def main():
    if sys.argv[1:] == ["record"]:
        record(json.load(sys.stdin))
        return
    if sys.argv[1:] == ["timer"]:
        try:
            recent = time.time() - (ROUTES / "requested").lstat().st_mtime <= 90
        except FileNotFoundError:
            recent = False
        if not recent:
            # Не допустить паузы перед входом, если преподаватель закрыл панель.
            result = subprocess.run(["runuser", "-u", "examcontroller", "--", "/usr/bin/python3", "-I", "-c",
                """import sqlite3
db=sqlite3.connect("file:/var/lib/exam-lab-controller/controller.sqlite3?mode=ro",uri=True)
print(bool(db.execute("SELECT 1 FROM exam_windows JOIN selected_exam_windows USING(exam_id) "
                      "WHERE ended_utc IS NULL AND ends_utc > strftime('%Y-%m-%dT%H:%M:%fZ','now')").fetchone()))
"""], check=True, capture_output=True, text=True, timeout=8)
            if result.stdout.strip() != "True":
                return
    data = None
    try:
        data = observe()
    finally:
        subprocess.run(["runuser", "-u", "examcontroller", "--", "/usr/bin/python3", "-B", "-Es", "-m",
                        "exam_controller.application.pilot_route", "record"], cwd=Path(__file__).resolve().parents[2],
                       input=json.dumps(data), text=True, check=True, timeout=5)


if __name__ == "__main__":
    main()
