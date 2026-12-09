#!/usr/bin/env python3
"""Show one recovery password on the operator's terminal and record the lookup."""

import argparse
import hashlib
import json
import os
import re
import sqlite3
import stat
import subprocess
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


VAULT = Path("/var/lib/exam-lab-recovery")
DATABASE = Path("/var/lib/exam-lab-controller/controller.sqlite3")
IDENTIFIER = re.compile(r"[A-Za-z0-9._-]{1,64}")
ACCOUNT_NAME = "ExamLab-Recovery"


def open_private(path, flags):
    descriptor = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    metadata = os.fstat(descriptor)
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) != 0o600:
        os.close(descriptor)
        raise ValueError("Небезопасный файл в хранилище восстановления")
    return descriptor


def read_envelope(database, device_id):
    with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)) as db:
        row = db.execute("SELECT key_id, ciphertext FROM device_recovery_keys WHERE device_id = ?", (device_id,)).fetchone()
    if not row:
        raise ValueError("Для указанного ПК нет квитанции восстановления")
    return row


def decrypt_envelope(vault, row, device_id):
    key_id, ciphertext = row
    if not re.fullmatch(r"[a-f0-9]{64}", key_id) or not isinstance(ciphertext, bytes) or len(ciphertext) != 384:
        raise ValueError("Некорректная зашифрованная квитанция")
    with os.fdopen(open_private(vault / f"{key_id}.pem", os.O_RDONLY), "rb") as key:
        key_path = f"/proc/self/fd/{key.fileno()}"
        options = {"pass_fds": (key.fileno(),), "capture_output": True, "check": True, "timeout": 5}
        public = subprocess.run(["openssl", "pkey", "-in", key_path, "-pubout", "-outform", "DER"], **options).stdout
        if hashlib.sha256(public).hexdigest() != key_id:
            raise ValueError("Закрытый ключ не соответствует квитанции")
        os.lseek(key.fileno(), 0, os.SEEK_SET)
        plaintext = subprocess.run([
            "openssl", "pkeyutl", "-decrypt", "-inkey", key_path,
            "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256",
        ], input=ciphertext, **options).stdout
    record = json.loads(plaintext)
    if (
        not isinstance(record, dict) or record.keys() != {"deviceId", "computerName", "accountName", "password"}
        or record["deviceId"] != device_id or record["accountName"] != ACCOUNT_NAME
        or not isinstance(record["computerName"], str) or not IDENTIFIER.fullmatch(record["computerName"])
        or not isinstance(record["password"], str) or not re.fullmatch(r"[!-~]{24,64}", record["password"])
    ):
        raise ValueError("Расшифрованная запись не соответствует указанному ПК")
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device_id")
    args = parser.parse_args()
    if not IDENTIFIER.fullmatch(args.device_id):
        parser.error("Укажите идентификатор зарегистрированного ПК")
    if os.geteuid() != 0 or not os.isatty(1):
        parser.error("Требуется привилегированный интерактивный терминал на VM")
    try:
        directory = VAULT.lstat()
        if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or stat.S_IMODE(directory.st_mode) != 0o700:
            raise ValueError("Небезопасный каталог восстановления")
        record = decrypt_envelope(VAULT, read_envelope(DATABASE, args.device_id), args.device_id)
        actor = os.environ.get("SUDO_USER", "root")
        with os.fdopen(open_private(VAULT / "access.jsonl", os.O_APPEND | os.O_CREAT | os.O_WRONLY), "a") as audit:
            audit.write(json.dumps({"utc": datetime.now(timezone.utc).isoformat(), "operator": actor,
                                    "deviceId": args.device_id, "action": "reveal-recovery-password"}) + "\n")
            audit.flush()
            os.fsync(audit.fileno())
        print(f"{record['computerName']}\\{ACCOUNT_NAME}")
        print(record["password"])
    except (OSError, sqlite3.Error, ValueError, subprocess.SubprocessError):
        parser.exit(1, "Не удалось получить подтверждённый пароль восстановления.\n")


if __name__ == "__main__":
    main()
