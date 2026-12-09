#!/usr/bin/env python3
"""Настоящий обычный профиль и Java/Git через стандартный WinRM без admin token."""

import json
from pathlib import Path
import uuid
from pypsrp.client import Client

ROOT = Path(__file__).resolve().parents[2]
WINRM_ENDPOINT = "PowerShell.7"
creds = json.loads((ROOT / ".local/vm/credentials.json").read_text())


def connect(username, password):
    return Client(
        "127.0.0.1",
        port=15985,
        ssl=False,
        username=username,
        password=password,
        auth="ntlm",
        encryption="always",
    )


def execute(client, code):
    output, streams, failed = client.execute_ps(code, configuration_name=WINRM_ENDPOINT)
    if failed:
        message = "\n".join(str(error) for error in streams.error)
        raise RuntimeError(message.replace(creds["student_password"], "[redacted]"))
    return output


admin = connect(creds["username"], creds["password"])
state = json.loads(
    execute(
        admin,
        (Path(__file__).parent / "powershell/Prepare-OrdinaryProfile.ps1")
        .read_text()
        .replace(
            "__PROFILE_NATIVE__",
            (Path(__file__).parent / "native/ExamLabUserProfile.cs")
            .read_text()
            .replace("'", "''"),
        ),
    )
)
run_id = uuid.uuid4().hex
try:
    if not state["AlreadyMember"]:
        execute(
            admin,
            "$g=Get-LocalGroup -SID S-1-5-32-580; Add-LocalGroupMember -Group $g -Member labstudent",
        )
    ordinary = connect(creds["student_username"], creds["student_password"])
    body = (ROOT / "vm/ordinary-user-probe.ps1").read_text(encoding="utf-8-sig")
    execute(ordinary, body.replace("__RUNID__", run_id))
    report_path = state["Profile"] + r"\Documents\OrdinaryCourse\baseline.json"
    destination = ROOT / ".local/vm/ordinary-baseline.json"
    admin.fetch(report_path, str(destination), configuration_name=WINRM_ENDPOINT)
    report = json.loads(destination.read_text(encoding="utf-8-sig"))
    if (
        report["RunId"] != run_id
        or report["SID"] != state["SID"]
        or report["AdministratorToken"]
    ):
        raise RuntimeError("Обычный token или свежесть результата не подтверждены.")
    print(json.dumps(report, ensure_ascii=False, indent=2))
finally:
    if not state["AlreadyMember"]:
        execute(
            admin,
            "$g=Get-LocalGroup -SID S-1-5-32-580; Remove-LocalGroupMember -Group $g -Member labstudent; if(Get-LocalGroupMember $g | Where-Object Name -like '*\\labstudent') {throw 'Membership cleanup failed'}",
        )
