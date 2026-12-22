"""Закрытые хранилища итогов WPR, трасс и диагностических архивов."""

from http import HTTPStatus
from tempfile import NamedTemporaryFile
from pathlib import Path
from tempfile import TemporaryDirectory
import errno
import hashlib
from zipfile import is_zipfile
from time import monotonic
import os
import secrets
import stat
from exam_controller.contracts.constants import (
    DIAGNOSTICS_DISK_RESERVE,
    FILE_TRACE_CHUNK,
    FILE_TRACE_DISK_RESERVE,
    FILE_TRACE_EXAM_PREFIX,
    FILE_TRACE_IDLE_SECONDS,
    FILE_TRACE_TOTAL_SECONDS,
    MAX_DIAGNOSTICS_REPORTS,
    MAX_DIAGNOSTICS_STORAGE,
)
from exam_controller.devices.registry import authenticated_device
from exam_controller.contracts.errors import FileTraceError
from exam_controller.persistence.database import (
    locked_private_directory,
    private_directory,
)


def file_trace_authorized(db, device_id, token, revision):
    authenticated_device(db, device_id, token)
    assigned = db.execute(
        "SELECT exam_id FROM assignments WHERE device_id = ? AND revision = ?",
        (device_id, revision),
    ).fetchone()
    exam_id = assigned["exam_id"] if assigned else None
    return exam_id is not None and exam_id.startswith(FILE_TRACE_EXAM_PREFIX)


def wpr_summary_authorized(db, report, token):
    authenticated_device(db, report["deviceId"], token)
    return db.execute(
        "SELECT 1 FROM assignments WHERE device_id = ? AND revision = ? AND exam_id = ?",
        (report["deviceId"], report["revision"], report["examId"]),
    ).fetchone() is not None


class WprSummaryStore:
    def __init__(self, path):
        self.path = path

    def available(self):
        try:
            return private_directory(self.path.lstat())
        except FileNotFoundError:
            return False

    def _existing(self, directory, filename, body):
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        try:
            descriptor = os.open(filename, flags, dir_fd=directory)
        except FileNotFoundError:
            return False
        except OSError as error:
            if error.errno == errno.ELOOP:
                raise FileExistsError("wpr-summary-conflict") from None
            raise
        with os.fdopen(descriptor, "rb") as source:
            metadata = os.fstat(source.fileno())
            if (
                not stat.S_ISREG(metadata.st_mode)
                or stat.S_IMODE(metadata.st_mode) != 0o600
                or metadata.st_uid != os.geteuid()
                or metadata.st_size != len(body)
                or source.read(len(body)) != body
            ):
                raise FileExistsError("wpr-summary-conflict")
        return True

    def save(self, report, body):
        identity = f'wpr-summary:v1:{report["deviceId"]}:{report["revision"]}:{report["runId"]}'
        report_id = hashlib.sha256(identity.encode("ascii")).hexdigest()[:32]
        receipt = {"reportId": report_id, "sha256": hashlib.sha256(body).hexdigest()}
        filename = f"{report_id}.json"
        with locked_private_directory(self.path) as directory:
            if self._existing(directory, filename, body):
                os.fsync(directory)
                return HTTPStatus.OK, receipt
            volume = os.fstatvfs(directory)
            if volume.f_bavail * volume.f_frsize < len(body) + FILE_TRACE_DISK_RESERVE:
                raise OSError(errno.ENOSPC, "wpr-summary-capacity")

            pending = f".incoming-{secrets.token_hex(16)}"
            descriptor = os.open(
                pending,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                0o600,
                dir_fd=directory,
            )
            try:
                with os.fdopen(descriptor, "wb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(body)
                    stream.flush()
                    os.fsync(stream.fileno())
                # The destination must be absent even if another writer ignores the lock.
                os.link(pending, filename, src_dir_fd=directory, dst_dir_fd=directory)
            finally:
                os.unlink(pending, dir_fd=directory)
            os.fsync(directory)
            return HTTPStatus.CREATED, receipt


class FileTraceStore:
    def __init__(self, path):
        self.path = path

    def available(self):
        try:
            return private_directory(self.path.lstat())
        except FileNotFoundError:
            return False

    def check_capacity(self, length):
        volume = os.statvfs(self.path)
        if length + FILE_TRACE_DISK_RESERVE > volume.f_bavail * volume.f_frsize:
            raise FileTraceError(HTTPStatus.INSUFFICIENT_STORAGE, "file-trace-capacity")

    def copy_and_check(self, incoming, set_timeout, length, digest, archive=None):
        checksum = hashlib.sha256()
        deadline = monotonic() + FILE_TRACE_TOTAL_SECONDS
        remaining = length
        while remaining:
            seconds_left = deadline - monotonic()
            if seconds_left <= 0:
                raise TimeoutError
            set_timeout(min(FILE_TRACE_IDLE_SECONDS, seconds_left))
            chunk = incoming.read1(min(FILE_TRACE_CHUNK, remaining))
            if not chunk:
                raise FileTraceError(HTTPStatus.BAD_REQUEST, "incomplete-body")
            if archive is not None:
                self.check_capacity(len(chunk))
                archive.write(chunk)
            checksum.update(chunk)
            remaining -= len(chunk)
        if not secrets.compare_digest(checksum.hexdigest(), digest):
            raise FileTraceError(HTTPStatus.BAD_REQUEST, "file-trace-digest-mismatch")

    def already_sealed(self, final, digest, length):
        if not final.exists():
            return False
        try:
            stored = (final / f"{digest}.zip").lstat()
        except FileNotFoundError:
            raise FileTraceError(
                HTTPStatus.CONFLICT, "file-trace-already-sealed"
            ) from None
        if (
            not stat.S_ISREG(stored.st_mode)
            or stat.S_IMODE(stored.st_mode) != 0o600
            or stored.st_size != length
        ):
            raise FileTraceError(HTTPStatus.CONFLICT, "file-trace-already-sealed")
        return True

    def save(self, device_id, revision, digest, incoming, set_timeout, length):
        report_id = hashlib.sha256(
            f"file-trace:v1:{device_id}:{revision}".encode("ascii")
        ).hexdigest()[:32]
        final = self.path / report_id
        directory = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if not private_directory(os.fstat(directory)):
                raise FileTraceError(HTTPStatus.NOT_FOUND, "not-found")
            if self.already_sealed(final, digest, length):
                self.copy_and_check(incoming, set_timeout, length, digest)
                os.fsync(directory)
                return HTTPStatus.OK, report_id

            self.check_capacity(length)
            with TemporaryDirectory(prefix=".incoming-", dir=self.path) as staging_path:
                staging = Path(staging_path)
                descriptor = os.open(
                    staging / f"{digest}.zip", os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600
                )
                with os.fdopen(descriptor, "w+b") as archive:
                    self.copy_and_check(incoming, set_timeout, length, digest, archive)
                    archive.seek(0)
                    if archive.read(4) not in (
                        b"PK\x03\x04",
                        b"PK\x05\x06",
                    ) or not is_zipfile(archive):
                        raise FileTraceError(HTTPStatus.BAD_REQUEST, "invalid-zip")
                    os.fsync(archive.fileno())
                staging_dir = os.open(staging, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(staging_dir)
                    try:
                        staging.rename(final)
                    except OSError as error:
                        if error.errno not in (
                            errno.EEXIST,
                            errno.ENOTEMPTY,
                        ) or not self.already_sealed(final, digest, length):
                            raise
                        os.fsync(directory)
                        return HTTPStatus.OK, report_id
                    os.fsync(directory)
                finally:
                    os.close(staging_dir)
            return HTTPStatus.CREATED, report_id
        finally:
            os.close(directory)


class DiagnosticStore:
    def __init__(self, path):
        self.path = path

    def available(self):
        try:
            return private_directory(self.path.lstat())
        except FileNotFoundError:
            return False

    def save(self, body):
        report_id = hashlib.sha256(body).hexdigest()[:32]
        final = self.path / f"{report_id}.zip"
        with locked_private_directory(self.path) as directory:
            if final.exists():
                flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
                with os.fdopen(os.open(final, flags), "rb") as source:
                    metadata = os.fstat(source.fileno())
                    if (
                        not stat.S_ISREG(metadata.st_mode)
                        or stat.S_IMODE(metadata.st_mode) != 0o600
                        or metadata.st_uid != os.geteuid()
                        or metadata.st_size != len(body)
                        or source.read(len(body)) != body
                    ):
                        raise OSError("diagnostics-archive-mismatch")
                os.fsync(directory)
                return report_id

            volume = os.fstatvfs(directory)
            if volume.f_bavail * volume.f_frsize < len(body) + DIAGNOSTICS_DISK_RESERVE:
                return None
            archives = [entry.lstat() for entry in self.path.glob("*.zip")]
            if (
                len(archives) >= MAX_DIAGNOSTICS_REPORTS
                or sum(entry.st_size for entry in archives) + len(body)
                > MAX_DIAGNOSTICS_STORAGE
            ):
                return None
            with NamedTemporaryFile(
                dir=self.path, prefix=".incoming-", delete=False
            ) as stream:
                temporary = Path(stream.name)
                try:
                    stream.write(body)
                    stream.flush()
                    os.fsync(stream.fileno())
                    temporary.rename(final)
                    os.fsync(directory)
                finally:
                    temporary.unlink(missing_ok=True)
            return report_id
