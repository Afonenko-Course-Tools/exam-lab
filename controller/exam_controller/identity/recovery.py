"""Хранение зашифрованного ключа локального восстановления."""

from http import HTTPStatus
from exam_controller.devices.registry import authenticated_device
from exam_controller.contracts.validation import parse_recovery_key_request


def save_recovery_key(db, expected_key_id, token, body):
    device_id, key_id, ciphertext = parse_recovery_key_request(body)
    db.execute("BEGIN IMMEDIATE")
    authenticated_device(db, device_id, token)
    if key_id != expected_key_id:
        return HTTPStatus.FORBIDDEN, "recovery-key-id-mismatch"
    existing = db.execute(
        "SELECT key_id, ciphertext FROM device_recovery_keys WHERE device_id = ?",
        (device_id,),
    ).fetchone()
    if existing is None:
        db.execute(
            "INSERT INTO device_recovery_keys VALUES (?, ?, ?)",
            (device_id, key_id, ciphertext),
        )
    elif (existing["key_id"], existing["ciphertext"]) != (key_id, ciphertext):
        return HTTPStatus.CONFLICT, "recovery-key-already-stored"
    return HTTPStatus.NO_CONTENT, None
