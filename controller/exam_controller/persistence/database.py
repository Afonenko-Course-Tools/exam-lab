"""Защищённые пути, SQLite и миграции."""

from contextlib import contextmanager
import fcntl
import os
import sqlite3
import stat
from exam_controller.contracts.constants import TEACHER_PROXY_TOKEN
from exam_controller.contracts.validation import valid_code


def connect(path, create=False, *, read_only=False):
    mode = "rwc" if create else "rw"
    if read_only:
        mode = "ro"
    db = sqlite3.connect(f"{path.as_uri()}?mode={mode}", uri=True)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def migrate_exam_windows(db):
    if "auto_version" not in {
        row["name"] for row in db.execute("PRAGMA table_info(exam_windows)")
    }:
        db.execute("ALTER TABLE exam_windows ADD COLUMN auto_version TEXT")
        db.commit()


def migrate_assignment_history(db):
    """Remove the legacy uniqueness constraint without discarding history."""
    indexes = db.execute("PRAGMA index_list(assignments)").fetchall()
    legacy = any(
        row["unique"]
        and [
            column["name"]
            for column in db.execute(f"PRAGMA index_info({row['name']!r})")
        ]
        == ["device_id", "exam_id"]
        for row in indexes
    )
    if not legacy:
        return
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("""CREATE TABLE assignments_new (
            device_id TEXT NOT NULL REFERENCES devices(device_id),
            revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 2147483647),
            exam_id TEXT, PRIMARY KEY (device_id, revision))""")
        db.execute(
            "INSERT INTO assignments_new SELECT device_id, revision, exam_id FROM assignments"
        )
        db.execute("DROP TABLE assignments")
        db.execute("ALTER TABLE assignments_new RENAME TO assignments")
        db.commit()
    except Exception:
        db.rollback()
        raise


def private_directory(metadata):
    return (
        stat.S_ISDIR(metadata.st_mode)
        and stat.S_IMODE(metadata.st_mode) == 0o700
        and metadata.st_uid == os.geteuid()
    )


@contextmanager
def locked_private_directory(path):
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if not private_directory(os.fstat(directory)):
            raise ValueError(
                "Каталог должен принадлежать контроллеру и иметь права 0700"
            )
        fcntl.flock(directory, fcntl.LOCK_EX)
        yield directory
    finally:
        os.close(directory)


def private_db_path(path):
    path = path.resolve()
    if path.parent.stat().st_mode & 0o077:
        raise ValueError("Ограничьте доступ к каталогу БД до 0700")
    if path.exists() and path.stat().st_mode & 0o077:
        raise ValueError("Ограничьте доступ к файлу БД до 0600")
    return path


def read_private_hex_token(path, service):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as token_file:
        metadata = os.fstat(token_file.fileno())
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_mode & 0o077
            or metadata.st_uid != os.geteuid()
        ):
            raise ValueError(
                "Владелец файла секрета должен совпадать с учётной записью контроллера, права 0600 или строже"
            )
        try:
            token = token_file.read(66).decode("ascii").removesuffix("\n")
        except UnicodeDecodeError:
            raise ValueError(f"Недопустимый формат секрета {service}") from None
    if not valid_code(TEACHER_PROXY_TOKEN, token):
        raise ValueError(f"Недопустимый формат секрета {service}")
    return token


def read_teacher_proxy_token(path):
    return read_private_hex_token(path, "Nginx")
