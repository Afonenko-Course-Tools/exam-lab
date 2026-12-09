"""Регистрация, аутентификация и история назначений ПК."""

import hashlib
import secrets
from exam_controller.contracts.constants import MAX_REVISION


def assignment(row):
    exam_id = row["exam_id"]
    return {
        "revision": row["revision"],
        "mode": "normal" if exam_id is None else "exam",
        "examId": exam_id,
    }


def device_row(db, device_id):
    return db.execute(
        "SELECT * FROM devices WHERE device_id = ?", (device_id,)
    ).fetchone()


def current_assignment(db, device_id):
    return assignment(
        db.execute(
            "SELECT revision, exam_id FROM assignments WHERE device_id = ? ORDER BY revision DESC LIMIT 1",
            (device_id,),
        ).fetchone()
    )


def token_digest(token):
    return hashlib.sha256(token.encode("ascii")).digest()


def authenticated_device(db, device_id, token):
    device = device_row(db, device_id)
    expected = bytes(32) if device is None else device["token_digest"]
    if not secrets.compare_digest(expected, token_digest(token)) or device is None:
        raise PermissionError("invalid-credentials")
    return device


def register(db, device_id, rotate=False):
    db.execute("BEGIN IMMEDIATE")
    exists = device_row(db, device_id) is not None
    token = secrets.token_urlsafe(32)
    if rotate:
        if not exists:
            raise ValueError("Устройство не зарегистрировано")
        db.execute(
            "UPDATE devices SET token_digest = ? WHERE device_id = ?",
            (token_digest(token), device_id),
        )
        db.execute(
            """UPDATE lti_guest_bindings SET state = 'revoked', closed = 1, submission = NULL
               WHERE device_id = ? AND closed = 0""",
            (device_id,),
        )
    else:
        if exists:
            raise ValueError("Устройство уже зарегистрировано")
        db.execute(
            "INSERT INTO devices (device_id, token_digest) VALUES (?, ?)",
            (device_id, token_digest(token)),
        )
        db.execute("INSERT INTO assignments VALUES (?, 1, NULL)", (device_id,))
    return token


def assign(db, device_id, exam_id):
    db.execute("BEGIN IMMEDIATE")
    return assign_locked(db, device_id, exam_id)


def assign_locked(db, device_id, exam_id, *, force=False):
    if device_row(db, device_id) is None:
        raise ValueError("Устройство не зарегистрировано")
    current = current_assignment(db, device_id)
    if current["examId"] == exam_id and not force:
        return current
    if current["revision"] == MAX_REVISION:
        raise ValueError("Исчерпаны номера назначений")
    db.execute(
        "INSERT INTO assignments VALUES (?, ?, ?)",
        (device_id, current["revision"] + 1, exam_id),
    )
    if exam_id is not None:
        boot = db.execute(
            "SELECT boot_utc FROM device_boots WHERE device_id = ?", (device_id,)
        ).fetchone()
        if boot:
            db.execute(
                "INSERT INTO assignment_boots VALUES (?, ?, ?)",
                (device_id, current["revision"] + 1, boot["boot_utc"]),
            )
    return current_assignment(db, device_id)


def assignment_boot(db, device_id, revision):
    row = db.execute(
        "SELECT boot_utc FROM assignment_boots WHERE device_id = ? AND revision = ?",
        (device_id, revision),
    ).fetchone()
    return row["boot_utc"] if row else None
