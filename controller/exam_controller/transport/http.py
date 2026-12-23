"""HTTP-транспорт; предметная логика не зависит от обработчика."""

from http.server import BaseHTTPRequestHandler
from io import BytesIO
from http import HTTPStatus
from http.server import ThreadingHTTPServer
from contextlib import closing
import errno
from zipfile import is_zipfile
import json
import re
import secrets
import sqlite3
from time import monotonic
from exam_controller.contracts import clock
from exam_controller.identity.certificates import (
    issue_guest_certificate,
    record_lti_binding,
)
from exam_controller.contracts.constants import (
    BEARER,
    DIAGNOSTICS_PATH,
    ENROLLMENT_CLAIM,
    ENROLLMENT_PATH,
    FILE_TRACE_DIGEST,
    FILE_TRACE_LENGTH,
    FILE_TRACE_PATH,
    FILE_TRACE_REVISION,
    IDENTIFIER,
    LTI_BEARER,
    LTI_BINDING_PATH,
    LTI_CERTIFICATE_PATH,
    MAX_BODY,
    MAX_DIAGNOSTICS_BODY,
    MAX_RECOVERY_BODY,
    MAX_REVISION,
    POLL_PATH,
    RECOVERY_KEY_PATH,
    TEACHER_PATH,
    TEACHER_PROXY_HEADER,
    TEACHER_PROXY_TOKEN,
    WPR_SUMMARY_BODY_SECONDS,
    WPR_SUMMARY_MAX_BODY,
    WPR_SUMMARY_PATH,
)
from exam_controller.devices.registry import assignment_boot
from exam_controller.identity.enrollment import EnrollmentSlot, WazuhEnrollmentError
from exam_controller.contracts.errors import (
    CertificateUnavailable,
    FileTraceError,
    RequestError,
)
from exam_controller.devices.polling import poll, network_phase
from exam_controller.contracts.validation import (
    enrollment_client_allowed,
    parse_poll,
    parse_wpr_summary,
    unique_keys,
    valid_code,
)
from exam_controller.devices.readiness import readiness_snapshots
from exam_controller.identity.recovery import save_recovery_key
from exam_controller.persistence.database import connect
from exam_controller.artifacts.uploads import file_trace_authorized, wpr_summary_authorized
from exam_controller.presentation.readiness import readiness_html


class ControllerHTTPServer(ThreadingHTTPServer):
    # Клиенты одного экзамена могут начать выгрузку одновременно после normal.
    request_queue_size = 128


class PollHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, _format, *_values):
        pass

    def reply(self, status_code, obj, *, support=False, assignment_boot_utc=None, guest_network=None):
        body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        if assignment_boot_utc:
            self.send_header("X-ExamLab-Assignment-Boot", assignment_boot_utc)
        if guest_network:
            self.send_header("X-ExamLab-Network-Phase", guest_network["phase"])
            self.send_header("X-ExamLab-Network-Boot", guest_network["bootUtc"])
            self.send_header("X-ExamLab-Network-Guest", guest_network["guestSessionId"])
        if support:
            self.send_header("X-ExamLab-Support", "1")
            self.send_header("X-ExamLab-Admin-Label", "1")
        self.end_headers()
        self.wfile.write(body)

    def trusted_proxy(self):
        token = getattr(self.server, "teacher_proxy_token", None)
        proof = self.headers.get_all(TEACHER_PROXY_HEADER, [])
        return (
            token is not None
            and len(proof) == 1
            and valid_code(TEACHER_PROXY_TOKEN, proof[0])
            and secrets.compare_digest(token, proof[0])
        )

    def do_GET(self):
        if self.path != TEACHER_PATH or not self.trusted_proxy():
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not-found"})
            return
        now = clock.utc_now()
        try:
            with closing(connect(self.server.db_path, read_only=True)) as db, db:
                snapshots = readiness_snapshots(db, now)
        except sqlite3.Error:
            self.reply(
                HTTPStatus.SERVICE_UNAVAILABLE, {"error": "database-unavailable"}
            )
            return
        body = readiness_html(snapshots, now).encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Language", "ru")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        )
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path == LTI_BINDING_PATH:
            self.receive_lti_binding()
            return
        if self.path == LTI_CERTIFICATE_PATH:
            self.receive_guest_certificate()
            return
        if self.path == ENROLLMENT_PATH:
            self.receive_enrollment()
            return
        if self.path == RECOVERY_KEY_PATH:
            self.receive_recovery_key()
            return
        if self.path == DIAGNOSTICS_PATH:
            self.receive_diagnostics()
            return
        if self.path == FILE_TRACE_PATH:
            self.receive_file_trace()
            return
        if self.path == WPR_SUMMARY_PATH:
            self.receive_wpr_summary()
            return
        if self.path != POLL_PATH:
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not-found"})
            return
        auth = self.headers.get_all("Authorization", [])
        bearer = BEARER.fullmatch(auth[0]) if len(auth) == 1 else None
        if bearer is None:
            self.reply(HTTPStatus.UNAUTHORIZED, {"error": "invalid-credentials"})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (
            len(lengths) != 1
            or not re.fullmatch(r"[0-9]{1,12}", lengths[0])
            or "Transfer-Encoding" in self.headers
        ):
            self.reply(HTTPStatus.BAD_REQUEST, {"error": "invalid-content-length"})
            return
        length = int(lengths[0])
        if length > MAX_BODY:
            self.reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body-too-large"})
            return
        if self.headers.get_content_type() != "application/json":
            self.reply(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "invalid-content-type"}
            )
            return
        try:
            body = self.rfile.read(length)
            if len(body) != length:
                raise RequestError("incomplete-body")
            device_id, result, readiness, client = parse_poll(body)
            with closing(connect(self.server.db_path)) as db, db:
                response = poll(
                    db, device_id, bearer[1], result, readiness, client,
                    compatibility=getattr(self.server, "installation_compatibility", None),
                    route_dir=getattr(self.server, "route_dir", None),
                )
                bound_boot = (
                    assignment_boot(db, device_id, response["revision"])
                    if response["mode"] == "exam"
                    else None
                )
                guest_network = network_phase(db, device_id, response, clock.utc_now())
        except RequestError as error:
            self.reply(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        except PermissionError:
            self.reply(HTTPStatus.UNAUTHORIZED, {"error": "invalid-credentials"})
        except sqlite3.Error:
            self.reply(
                HTTPStatus.SERVICE_UNAVAILABLE, {"error": "database-unavailable"}
            )
        else:
            self.reply(
                HTTPStatus.OK, response, support=True, assignment_boot_utc=bound_boot,
                guest_network=guest_network,
            )

    def receive_recovery_key(self):
        expected_key_id = getattr(self.server, "recovery_key_id", None)
        if expected_key_id is None:
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not-found"})
            return
        auth = self.headers.get_all("Authorization", [])
        bearer = BEARER.fullmatch(auth[0]) if len(auth) == 1 else None
        if bearer is None:
            self.reply(HTTPStatus.UNAUTHORIZED, {"error": "invalid-credentials"})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (
            len(lengths) != 1
            or not re.fullmatch(r"[0-9]{1,12}", lengths[0])
            or "Transfer-Encoding" in self.headers
        ):
            self.reply(HTTPStatus.BAD_REQUEST, {"error": "invalid-content-length"})
            return
        length = int(lengths[0])
        if length > MAX_RECOVERY_BODY:
            self.reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body-too-large"})
            return
        if (
            len(self.headers.get_all("Content-Type", [])) != 1
            or self.headers.get_content_type() != "application/json"
        ):
            self.reply(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "invalid-content-type"}
            )
            return
        try:
            body = self.rfile.read(length)
            if len(body) != length:
                raise RequestError("incomplete-body")
            with closing(connect(self.server.db_path)) as db, db:
                status_code, error = save_recovery_key(
                    db, expected_key_id, bearer[1], body
                )
        except RequestError as error:
            self.reply(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        except PermissionError:
            self.reply(HTTPStatus.UNAUTHORIZED, {"error": "invalid-credentials"})
        except TimeoutError:
            self.reply(HTTPStatus.REQUEST_TIMEOUT, {"error": "recovery-key-timeout"})
        except sqlite3.Error:
            self.reply(
                HTTPStatus.SERVICE_UNAVAILABLE, {"error": "database-unavailable"}
            )
        else:
            if status_code != HTTPStatus.NO_CONTENT:
                self.reply(status_code, {"error": error})
                return
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

    def receive_guest_certificate(self):
        issuer = getattr(self.server, "lti_issuer", None)
        if issuer is None:
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not-found"})
            return
        auth = self.headers.get_all("Authorization", [])
        bearer = BEARER.fullmatch(auth[0]) if len(auth) == 1 else None
        if bearer is None:
            self.reply(HTTPStatus.UNAUTHORIZED, {"error": "invalid-credentials"})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (
            len(lengths) != 1
            or not re.fullmatch(r"[0-9]{1,12}", lengths[0])
            or "Transfer-Encoding" in self.headers
        ):
            self.reply(HTTPStatus.BAD_REQUEST, {"error": "invalid-content-length"})
            return
        length = int(lengths[0])
        if length > MAX_BODY:
            self.reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body-too-large"})
            return
        if (
            len(self.headers.get_all("Content-Type", [])) != 1
            or self.headers.get_content_type() != "application/json"
        ):
            self.reply(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "invalid-content-type"}
            )
            return
        try:
            body = self.rfile.read(length)
            if len(body) != length:
                raise RequestError("incomplete-body")
            with closing(connect(self.server.db_path)) as db, db:
                response = issue_guest_certificate(
                    db, issuer, self.server.automatic_lti_exams, bearer[1], body
                )
        except RequestError as error:
            self.reply(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        except PermissionError as error:
            status = (
                HTTPStatus.UNAUTHORIZED
                if str(error) == "invalid-credentials"
                else HTTPStatus.FORBIDDEN
            )
            self.reply(status, {"error": str(error)})
        except (CertificateUnavailable, sqlite3.Error):
            self.reply(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": "certificate-issuance-unavailable"},
            )
        except ValueError:
            self.reply(HTTPStatus.CONFLICT, {"error": "guest-certificate-conflict"})
        except TimeoutError:
            self.reply(
                HTTPStatus.REQUEST_TIMEOUT, {"error": "guest-certificate-timeout"}
            )
        else:
            self.reply(HTTPStatus.OK, response)

    def receive_lti_binding(self):
        token = getattr(self.server, "lti_binding_token", None)
        if token is None:
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not-found"})
            return
        auth = self.headers.get_all("Authorization", [])
        bearer = LTI_BEARER.fullmatch(auth[0]) if len(auth) == 1 else None
        if bearer is None or not secrets.compare_digest(token, bearer[1]):
            self.reply(HTTPStatus.UNAUTHORIZED, {"error": "invalid-credentials"})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (
            len(lengths) != 1
            or not re.fullmatch(r"[0-9]{1,12}", lengths[0])
            or "Transfer-Encoding" in self.headers
        ):
            self.reply(HTTPStatus.BAD_REQUEST, {"error": "invalid-content-length"})
            return
        length = int(lengths[0])
        if length > MAX_BODY:
            self.reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body-too-large"})
            return
        if (
            len(self.headers.get_all("Content-Type", [])) != 1
            or self.headers.get_content_type() != "application/json"
        ):
            self.reply(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "invalid-content-type"}
            )
            return
        try:
            body = self.rfile.read(length)
            if len(body) != length:
                raise RequestError("incomplete-body")
            try:
                payload = json.loads(
                    body.decode("utf-8"), object_pairs_hook=unique_keys
                )
            except (ValueError, RecursionError):
                raise RequestError("invalid-json") from None
            with closing(connect(self.server.db_path)) as db, db:
                result = record_lti_binding(
                    db,
                    payload,
                    route_dir=getattr(self.server, "route_dir", None),
                    automatic_issuance_exams=(
                        self.server.automatic_lti_exams
                        if getattr(self.server, "lti_issuer", None)
                        else ()
                    ),
                )
        except RequestError as error:
            self.reply(HTTPStatus.BAD_REQUEST, {"error": str(error)})
        except TimeoutError:
            self.reply(HTTPStatus.REQUEST_TIMEOUT, {"error": "lti-binding-timeout"})
        except sqlite3.Error:
            self.reply(
                HTTPStatus.SERVICE_UNAVAILABLE, {"error": "database-unavailable"}
            )
        else:
            if result == HTTPStatus.NO_CONTENT:
                self.send_response(result)
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
            elif result == HTTPStatus.ACCEPTED:
                self.reply(result, {"state": "network-phase-pending"})
            else:
                self.reply(result, {"error": "lti-binding-unavailable"})

    def receive_enrollment(self):
        if not self.trusted_proxy():
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not-found"})
            return
        if not enrollment_client_allowed(
            self.headers.get_all("X-ExamLab-Client-Address", [])
        ):
            self.reply(HTTPStatus.FORBIDDEN, {"error": "client-network-denied"})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (
            len(lengths) != 1
            or not re.fullmatch(r"[0-9]{1,3}", lengths[0])
            or "Transfer-Encoding" in self.headers
        ):
            self.reply(HTTPStatus.BAD_REQUEST, {"error": "invalid-content-length"})
            return
        length = int(lengths[0])
        if length > 512:
            self.reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body-too-large"})
            return
        if self.headers.get_content_type() != "application/json":
            self.reply(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "invalid-content-type"}
            )
            return
        try:
            body = self.rfile.read(length)
            if len(body) != length:
                raise RequestError("incomplete-body")
            try:
                payload = json.loads(body, object_pairs_hook=unique_keys)
            except (ValueError, RecursionError):
                raise RequestError("invalid-json") from None
            if (
                not isinstance(payload, dict)
                or payload.keys() != {"claim"}
                or not valid_code(ENROLLMENT_CLAIM, payload["claim"])
            ):
                raise RequestError("invalid-enrollment-claim")
            pilot = getattr(self.server, "diagnostic_enrollment", None)
            slot = pilot or EnrollmentSlot(
                self.server.db_path.parent / "windows-enrollment"
            )
            with closing(connect(self.server.db_path, read_only=pilot is None)) as db:
                status_code, response = slot.claim(payload["claim"], db)
        except RequestError as error:
            status_code, response = HTTPStatus.BAD_REQUEST, {"error": str(error)}
        except TimeoutError:
            status_code, response = (
                HTTPStatus.REQUEST_TIMEOUT,
                {"error": "enrollment-timeout"},
            )
        except PermissionError:
            status_code, response = HTTPStatus.GONE, {"error": "enrollment-unavailable"}
        except WazuhEnrollmentError:
            status_code, response = (
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": "diagnostic-wazuh-unavailable"},
            )
        except (OSError, sqlite3.Error, ValueError, KeyError, TypeError):
            status_code, response = (
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": "enrollment-unavailable"},
            )
        self.reply(status_code, response)

    def receive_file_trace(self):
        def exact_header(name):
            values = self.headers.get_all(name, [])
            return values[0] if len(values) == 1 else None

        try:
            store = getattr(self.server, "file_trace_store", None)
            if store is None or not store.available():
                raise FileTraceError(HTTPStatus.NOT_FOUND, "not-found")
            authorization = exact_header("Authorization")
            bearer = BEARER.fullmatch(authorization) if authorization else None
            if bearer is None:
                raise FileTraceError(HTTPStatus.UNAUTHORIZED, "invalid-credentials")
            device_id = exact_header("X-ExamLab-Device")
            revision = exact_header("X-ExamLab-Revision")
            digest = exact_header("X-ExamLab-Trace-Sha256")
            if (
                not valid_code(IDENTIFIER, device_id)
                or not valid_code(FILE_TRACE_REVISION, revision)
                or int(revision) > MAX_REVISION
                or not valid_code(FILE_TRACE_DIGEST, digest)
            ):
                raise FileTraceError(
                    HTTPStatus.BAD_REQUEST, "invalid-file-trace-headers"
                )
            length = exact_header("Content-Length")
            if (
                not valid_code(FILE_TRACE_LENGTH, length)
                or "Transfer-Encoding" in self.headers
            ):
                raise FileTraceError(HTTPStatus.BAD_REQUEST, "invalid-content-length")
            if (
                exact_header("Content-Type") is None
                or self.headers.get_content_type() != "application/zip"
            ):
                raise FileTraceError(
                    HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "invalid-content-type"
                )
            revision = int(revision)
            with closing(connect(self.server.db_path, read_only=True)) as db:
                try:
                    allowed = file_trace_authorized(db, device_id, bearer[1], revision)
                except PermissionError as error:
                    raise FileTraceError(
                        HTTPStatus.UNAUTHORIZED, "invalid-credentials"
                    ) from error
            if not allowed:
                raise FileTraceError(
                    HTTPStatus.FORBIDDEN, "file-trace-assignment-required"
                )
            status, report_id = store.save(
                device_id,
                revision,
                digest.lower(),
                self.rfile,
                self.connection.settimeout,
                int(length),
            )
            answer = {"reportId": report_id}
        except FileTraceError as error:
            status, answer = error.status, {"error": str(error)}
        except TimeoutError:
            status, answer = HTTPStatus.REQUEST_TIMEOUT, {"error": "file-trace-timeout"}
        except sqlite3.Error:
            status, answer = (
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": "database-unavailable"},
            )
        except OSError as error:
            if error.errno in (errno.ENOSPC, errno.EDQUOT):
                status, answer = (
                    HTTPStatus.INSUFFICIENT_STORAGE,
                    {"error": "file-trace-capacity"},
                )
            else:
                status, answer = (
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    {"error": "file-trace-unavailable"},
                )
        try:
            self.connection.settimeout(5)
            self.reply(status, answer)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    def receive_wpr_summary(self):
        auth = self.headers.get_all("Authorization", [])
        bearer = BEARER.fullmatch(auth[0]) if len(auth) == 1 else None
        if bearer is None:
            self.reply(HTTPStatus.UNAUTHORIZED, {"error": "invalid-credentials"})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (
            len(lengths) != 1
            or not re.fullmatch(r"[0-9]{1,12}", lengths[0])
            or "Transfer-Encoding" in self.headers
        ):
            self.reply(HTTPStatus.BAD_REQUEST, {"error": "invalid-content-length"})
            return
        length = int(lengths[0])
        if length > WPR_SUMMARY_MAX_BODY:
            self.reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body-too-large"})
            return
        if (
            len(self.headers.get_all("Content-Type", [])) != 1
            or self.headers.get_content_type() != "application/json"
        ):
            self.reply(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "invalid-content-type"}
            )
            return
        try:
            store = getattr(self.server, "wpr_summary_store", None)
            if store is None or not store.available():
                self.reply(HTTPStatus.NOT_FOUND, {"error": "not-found"})
                return

            deadline = monotonic() + WPR_SUMMARY_BODY_SECONDS
            body = bytearray()
            while len(body) < length:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise TimeoutError
                self.connection.settimeout(remaining)
                chunk = self.rfile.read1(length - len(body))
                if not chunk:
                    raise RequestError("incomplete-body")
                body.extend(chunk)
            body = bytes(body)
            report = parse_wpr_summary(body)
            with closing(connect(self.server.db_path, read_only=True)) as db:
                try:
                    allowed = wpr_summary_authorized(db, report, bearer[1])
                except PermissionError:
                    self.connection.settimeout(5)
                    self.reply(HTTPStatus.UNAUTHORIZED, {"error": "invalid-credentials"})
                    return
            if allowed:
                status, answer = store.save(report, body)
            else:
                status, answer = (
                    HTTPStatus.FORBIDDEN,
                    {"error": "wpr-summary-assignment-required"},
                )
        except RequestError as error:
            status, answer = HTTPStatus.BAD_REQUEST, {"error": str(error)}
        except TimeoutError:
            status, answer = HTTPStatus.REQUEST_TIMEOUT, {"error": "wpr-summary-timeout"}
        except FileExistsError:
            status, answer = HTTPStatus.CONFLICT, {"error": "wpr-summary-conflict"}
        except sqlite3.Error:
            status, answer = (
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": "database-unavailable"},
            )
        except (BrokenPipeError, ConnectionResetError):
            return
        except (OSError, ValueError) as error:
            if isinstance(error, OSError) and error.errno in (errno.ENOSPC, errno.EDQUOT):
                status, answer = (
                    HTTPStatus.INSUFFICIENT_STORAGE,
                    {"error": "wpr-summary-capacity"},
                )
            else:
                status, answer = (
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    {"error": "wpr-summary-unavailable"},
                )
        try:
            self.connection.settimeout(5)
            self.reply(status, answer)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    def receive_diagnostics(self):
        store = getattr(self.server, "diagnostics_store", None)
        if store is None or not store.available():
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not-found"})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (
            len(lengths) != 1
            or not re.fullmatch(r"[0-9]{1,12}", lengths[0])
            or "Transfer-Encoding" in self.headers
        ):
            self.reply(HTTPStatus.BAD_REQUEST, {"error": "invalid-content-length"})
            return
        length = int(lengths[0])
        if length > MAX_DIAGNOSTICS_BODY:
            self.reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body-too-large"})
            return
        if self.headers.get_content_type() != "application/zip":
            self.reply(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "invalid-content-type"}
            )
            return
        try:
            body = self.rfile.read(length)
            if (
                len(body) != length
                or not body.startswith(b"PK\x03\x04")
                or not is_zipfile(BytesIO(body))
            ):
                self.reply(HTTPStatus.BAD_REQUEST, {"error": "invalid-zip"})
                return
            report_id = store.save(body)
        except (OSError, ValueError) as error:
            code = (
                "diagnostics-capacity"
                if getattr(error, "errno", None) in (errno.ENOSPC, errno.EDQUOT)
                else "diagnostics-unavailable"
            )
            self.reply(HTTPStatus.SERVICE_UNAVAILABLE, {"error": code})
            return
        if report_id is None:
            self.reply(
                HTTPStatus.SERVICE_UNAVAILABLE, {"error": "diagnostics-capacity"}
            )
            return
        self.reply(HTTPStatus.CREATED, {"reportId": report_id})
