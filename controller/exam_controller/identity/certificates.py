"""Выпуск и привязка клиентских сертификатов LTI."""

from http import HTTPStatus
import base64
import hashlib
import json
import os
import sqlite3
import stat
from datetime import timedelta
from exam_controller.contracts import clock
from exam_controller.contracts.constants import (
    FILE_TRACE_EXAM_PREFIX,
    IDENTIFIER,
    LTI_CERTIFICATE_LIFETIME,
    LTI_CERT_ID,
    SESSION_FIELDS,
    SELECTED_SCOPE,
)
from exam_controller.devices.registry import authenticated_device, current_assignment
from exam_controller.contracts.errors import CertificateUnavailable, RequestError
from exam_controller.exams.route import route_decision
from exam_controller.exams.assignments import exam_window, require_exam_window, selected_window
from exam_controller.contracts.validation import (
    iso_utc,
    parse_guest_certificate_request,
    valid_code,
    valid_lti_payload,
    valid_session_target,
)
from exam_controller.exams.sessions import (
    lti_binding_target, selected_lti_guest, network_work_acknowledged,
)


def read_issuer_file(directory_fd, filename):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(filename, flags, dir_fd=directory_fd), "rb") as source:
        info = os.fstat(source.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
        ):
            raise ValueError(
                "Файлы удостоверяющего центра должны принадлежать контроллеру и иметь права 0600 или строже"
            )
        data = source.read(16385)
    if not data or len(data) > 16384:
        raise ValueError("Недопустимый размер файла удостоверяющего центра")
    return data


class GuestCertificateIssuer:
    """Dedicated client-only CA, enabled explicitly for automatic LTI."""

    def __init__(self, path):
        try:
            from cryptography import x509
            from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
        except ImportError:
            raise ValueError(
                "Для выдачи сертификатов требуется библиотека cryptography"
            ) from None

        directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ValueError(
                    "Каталог удостоверяющего центра должен быть закрытым и принадлежать контроллеру"
                )
            key = serialization.load_pem_private_key(
                read_issuer_file(directory, "client-ca.key"), password=None
            )
            ca = x509.load_pem_x509_certificate(
                read_issuer_file(directory, "client-ca.crt")
            )
        except (TypeError, UnsupportedAlgorithm, ValueError):
            raise ValueError(
                "Не удалось загрузить удостоверяющий центр Guest"
            ) from None
        finally:
            os.close(directory)

        try:
            constraints = ca.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value
            usage = ca.extensions.get_extension_for_class(x509.KeyUsage).value
            ca.verify_directly_issued_by(ca)
            if (
                not constraints.ca
                or constraints.path_length != 0
                or not usage.key_cert_sign
                or not isinstance(key, rsa.RSAPrivateKey)
                or key.key_size < 2048
                or key.public_key() != ca.public_key()
            ):
                raise ValueError("Неверные параметры выделенного CA")
        except (
            x509.ExtensionNotFound,
            InvalidSignature,
            UnsupportedAlgorithm,
            ValueError,
            TypeError,
        ):
            raise ValueError(
                "Не подтверждён выделенный удостоверяющий центр Guest"
            ) from None
        self.x509, self.hashes, self.serialization, self.rsa = (
            x509,
            hashes,
            serialization,
            rsa,
        )
        self.request_errors = (TypeError, UnsupportedAlgorithm, ValueError)
        self.ca, self.key = ca, key
        self.issuer_der = ca.public_bytes(serialization.Encoding.DER)
        self.issuer_id = hashlib.sha256(self.issuer_der).hexdigest()

    def issue(self, csr, now):
        x509 = self.x509
        try:
            request = x509.load_pem_x509_csr(csr)
            public_key = request.public_key()
            subject = x509.Name(
                [x509.NameAttribute(x509.NameOID.COMMON_NAME, "ExamLab Guest")]
            )
            if (
                request.subject != subject
                or not isinstance(public_key, self.rsa.RSAPublicKey)
                or public_key.key_size != 2048
                or public_key.public_numbers().e != 65537
                or not isinstance(request.signature_hash_algorithm, self.hashes.SHA256)
                or not request.is_signature_valid
            ):
                raise ValueError("invalid-csr")
        except self.request_errors:
            raise RequestError("invalid-csr") from None

        expires = (now + LTI_CERTIFICATE_LIFETIME).replace(microsecond=0)
        if self.ca.not_valid_before_utc > now or self.ca.not_valid_after_utc <= expires:
            raise CertificateUnavailable(
                "Недопустимый срок действия удостоверяющего центра Guest"
            )
        starts = max(
            now.replace(microsecond=0) - timedelta(minutes=1),
            self.ca.not_valid_before_utc,
        )
        serial = x509.random_serial_number()
        leaf = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.ca.subject)
            .public_key(public_key)
            .serial_number(serial)
            .not_valid_before(starts)
            .not_valid_after(expires)
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .add_extension(
                x509.KeyUsage(
                    True, False, False, False, False, False, False, False, False
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    self.ca.public_key()
                ),
                critical=False,
            )
            .sign(self.key, self.hashes.SHA256())
        )
        serial_hex = (
            serial.to_bytes((serial.bit_length() + 7) // 8, "big").hex().upper()
        )
        return (
            f"{self.issuer_id}:{serial_hex}",
            leaf.public_bytes(self.serialization.Encoding.DER),
            expires,
        )


def bind_lti_certificate(db, cert_id, exam_id, device_id, target, now=None, minutes=15):
    if (
        not valid_code(LTI_CERT_ID, cert_id)
        or not valid_code(IDENTIFIER, device_id)
        or not valid_code(IDENTIFIER, exam_id)
        or exam_id.startswith(FILE_TRACE_EXAM_PREFIX)
        or not valid_session_target(target)
        or type(minutes) is not int
        or not 1 <= minutes <= 30
    ):
        raise ValueError("Недопустимый сертификат или привязка текущего сеанса")
    db.execute("BEGIN IMMEDIATE")
    now = now or clock.utc_now()
    observation = selected_lti_guest(db, device_id, exam_id, target, now)
    registered = db.execute(
        "SELECT * FROM lti_guest_bindings WHERE cert_id = ?", (cert_id,)
    ).fetchone()
    if registered is not None:
        if (
            registered["exam_id"] == exam_id
            and registered["device_id"] == device_id
            and lti_binding_target(registered) == target
            and not registered["closed"]
            and registered["state"] in ("pending", "verified")
            and registered["expires_utc"] > iso_utc(now)
        ):
            return
        raise ValueError("Сертификат уже использован для привязки Guest")
    if db.execute(
        "SELECT 1 FROM exam_windows WHERE exam_id = ?", (exam_id,)
    ).fetchone():
        require_exam_window(db, exam_id, now)
    save_lti_certificate(
        db,
        cert_id,
        exam_id,
        device_id,
        target,
        observation,
        now + timedelta(minutes=minutes),
    )


def save_lti_certificate(db, cert_id, exam_id, device_id, target, observation, expires):
    try:
        db.execute(
            """INSERT INTO lti_guest_bindings (cert_id, exam_id, device_id, revision, boot_utc, guest_session_id, expires_utc)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                cert_id,
                exam_id,
                device_id,
                *(target[key] for key in SESSION_FIELDS),
                iso_utc(expires),
            ),
        )
    except sqlite3.IntegrityError:
        raise ValueError("У этого сеанса Guest уже есть привязка сертификата") from None
    observation["ltiCertId"] = cert_id
    if observation.pop("confirmedStudent", None) is not None:
        db.execute(
            "UPDATE device_readiness SET guest_confirmed = 0 WHERE device_id = ?",
            (device_id,),
        )
    db.execute(
        "UPDATE device_campaign SET guest_observation = ? WHERE device_id = ?",
        (json.dumps(observation), device_id),
    )


def issue_guest_certificate(db, issuer, exams, token, body):
    device_id, exam_id, target, csr = parse_guest_certificate_request(body)
    db.execute("BEGIN IMMEDIATE")
    authenticated_device(db, device_id, token)
    if exam_id not in exams and not selected_window(db, exam_id):
        raise PermissionError("certificate-issuance-not-enabled")
    now = clock.utc_now()
    observation = selected_lti_guest(db, device_id, exam_id, target, now)
    digest = hashlib.sha256(csr).digest()
    existing = db.execute(
        """SELECT binding.cert_id, binding.closed, binding.state, binding.expires_utc,
                                    issued.csr_digest, issued.leaf_der, issued.issuer_der
                              FROM lti_guest_bindings binding
                              LEFT JOIN lti_issued_certificates issued ON issued.cert_id = binding.cert_id
                              WHERE binding.exam_id = ? AND binding.device_id = ? AND binding.revision = ?
                                AND binding.boot_utc = ? AND binding.guest_session_id = ?""",
        (exam_id, device_id, *(target[key] for key in SESSION_FIELDS)),
    ).fetchone()
    if existing is not None:
        if (
            existing["closed"]
            or existing["state"] not in ("pending", "verified")
            or (
                existing["expires_utc"] <= iso_utc(now)
                and existing["state"] != "verified"
            )
            or existing["csr_digest"] != digest
            or existing["issuer_der"] != issuer.issuer_der
            or observation.get("ltiCertId") != existing["cert_id"]
        ):
            raise ValueError("Сертификат не соответствует текущему сеансу Guest")
        if existing["state"] != "verified":
            require_exam_window(db, exam_id, now)
        leaf, issuer_der = existing["leaf_der"], existing["issuer_der"]
        if existing["expires_utc"] <= iso_utc(now + timedelta(minutes=3)):
            if existing["state"] != "verified":
                require_exam_window(db, exam_id, now)
            cert_id, leaf, expires = issuer.issue(csr, now)
            db.execute(
                "INSERT INTO lti_certificate_aliases VALUES (?, ?, ?)",
                (existing["cert_id"], cert_id, existing["expires_utc"]),
            )
            db.execute(
                "UPDATE lti_certificate_aliases SET canonical_cert_id = ? WHERE canonical_cert_id = ?",
                (cert_id, existing["cert_id"]),
            )
            db.execute(
                "DELETE FROM lti_issued_certificates WHERE cert_id = ?",
                (existing["cert_id"],),
            )
            db.execute(
                "UPDATE lti_guest_bindings SET cert_id = ?, expires_utc = ? WHERE cert_id = ?",
                (cert_id, iso_utc(expires), existing["cert_id"]),
            )
            db.execute(
                "INSERT INTO lti_issued_certificates VALUES (?, ?, ?, ?)",
                (cert_id, digest, leaf, issuer_der),
            )
            observation["ltiCertId"] = cert_id
            db.execute(
                "UPDATE device_campaign SET guest_observation = ? WHERE device_id = ?",
                (json.dumps(observation), device_id),
            )
    else:
        require_exam_window(db, exam_id, now)
        cert_id, leaf, expires = issuer.issue(csr, now)
        observation = selected_lti_guest(
            db, device_id, exam_id, target, clock.utc_now()
        )
        save_lti_certificate(
            db, cert_id, exam_id, device_id, target, observation, expires
        )
        issuer_der = issuer.issuer_der
        db.execute(
            "INSERT INTO lti_issued_certificates VALUES (?, ?, ?, ?)",
            (cert_id, digest, leaf, issuer_der),
        )
    return {
        "leaf": base64.b64encode(leaf).decode("ascii"),
        "issuer": base64.b64encode(issuer_der).decode("ascii"),
    }


def revoke_lti_certificate(db, cert_id):
    if not valid_code(LTI_CERT_ID, cert_id):
        raise ValueError("Недопустимый идентификатор сертификата")
    db.execute("BEGIN IMMEDIATE")
    result = db.execute(
        "UPDATE lti_guest_bindings SET state = 'revoked' WHERE cert_id = ?",
        (cert_id,),
    )
    if result.rowcount != 1:
        raise ValueError("Сертификат не зарегистрирован")


def record_lti_binding(db, payload, now=None, *, automatic_issuance_exams=(), route_dir=None):
    if not valid_lti_payload(payload):
        raise RequestError("invalid-lti-binding")
    cert_id, gateway_exam, uid = payload["certId"], payload["examId"], payload["uid"]
    db.execute("BEGIN IMMEDIATE")
    now = now or clock.utc_now()
    alias = db.execute(
        "SELECT canonical_cert_id FROM lti_certificate_aliases WHERE cert_id = ? AND expires_utc > ?",
        (cert_id, iso_utc(now)),
    ).fetchone()
    if alias:
        cert_id = alias["canonical_cert_id"]
    binding = db.execute(
        "SELECT * FROM lti_guest_bindings WHERE cert_id = ?", (cert_id,)
    ).fetchone()
    if (
        binding is None
        or binding["closed"]
        or binding["state"] not in ("pending", "verified")
        or binding["expires_utc"] <= iso_utc(now)
    ):
        return HTTPStatus.CONFLICT
    # Шлюз знает постоянное имя режима. Конкретное окно определяет только
    # выданный контроллером сертификат для текущего Guest.
    exam_id = binding["exam_id"]
    selected = selected_window(db, exam_id)
    if selected:
        if gateway_exam != SELECTED_SCOPE:
            return HTTPStatus.CONFLICT
    elif gateway_exam != exam_id or gateway_exam == SELECTED_SCOPE:
        return HTTPStatus.CONFLICT
    if (
        (exam_id in automatic_issuance_exams or selected)
        and not db.execute(
            "SELECT 1 FROM lti_issued_certificates WHERE cert_id = ?",
            (cert_id,),
        ).fetchone()
    ):
        return HTTPStatus.CONFLICT
    device_id = binding["device_id"]
    try:
        observation = selected_lti_guest(
            db, device_id, exam_id, lti_binding_target(binding), now
        )
    except ValueError:
        return HTTPStatus.CONFLICT
    if observation.get("ltiCertId") != cert_id:
        return HTTPStatus.CONFLICT
    if (
        selected
        or exam_id in automatic_issuance_exams
        or db.execute(
            "SELECT 1 FROM exam_windows WHERE exam_id = ?", (exam_id,)
        ).fetchone()
    ):
        if exam_window(db, exam_id, now)["state"] != "active":
            return HTTPStatus.CONFLICT
    def route_open():
        if route_dir is None:
            return True
        decision = route_decision(route_dir, gateway_exam, now, exam_window(db, exam_id, now)["endsUtc"], uid)
        if decision["ready"]:
            return True
        observation["routeIssue"] = decision["reason"]
        db.execute("UPDATE device_campaign SET guest_observation = ? WHERE device_id = ?",
                   (json.dumps(observation), device_id))
        return False

    if binding["uid"] == uid:
        if binding["state"] != "verified":
            return HTTPStatus.CONFLICT
        if not observation.get("networkWorkStarted"):
            if not route_open():
                return HTTPStatus.SERVICE_UNAVAILABLE
            observation.pop("routeIssue", None)
            observation["networkRequestedUtc"] = iso_utc(now)
            observation["networkWorkStarted"] = True
            db.execute(
                "UPDATE device_campaign SET guest_observation = ? WHERE device_id = ?",
                (json.dumps(observation), device_id),
            )
        return (HTTPStatus.NO_CONTENT if network_work_acknowledged(db, device_id, observation, now)
                else HTTPStatus.ACCEPTED)
    other_bindings = db.execute(
        """SELECT * FROM lti_guest_bindings
           WHERE exam_id = ? AND uid = ? AND cert_id != ? AND closed = 0 AND state IN ('verified', 'conflict')""",
        (exam_id, uid, cert_id),
    ).fetchall()
    conflicts = []
    unresolved = False
    for other in other_bindings:
        other_device_id = other["device_id"]
        if current_assignment(db, other_device_id)["revision"] != other["revision"]:
            continue
        try:
            selected = selected_lti_guest(
                db, other_device_id, exam_id, lti_binding_target(other), now
            )
        except ValueError:
            unresolved = True
        else:
            if selected.get("ltiCertId") == other["cert_id"]:
                conflicts.append(other["cert_id"])
            else:
                unresolved = True
    if binding["uid"] is not None or conflicts:
        db.execute(
            "UPDATE lti_guest_bindings SET uid = COALESCE(uid, ?) WHERE cert_id = ?",
            (uid, cert_id),
        )
        db.executemany(
            "UPDATE lti_guest_bindings SET state = 'conflict' WHERE cert_id = ?",
            ((affected,) for affected in (cert_id, *conflicts)),
        )
        return HTTPStatus.CONFLICT
    if unresolved:
        return HTTPStatus.CONFLICT
    if not route_open():
        return HTTPStatus.SERVICE_UNAVAILABLE
    observation.pop("routeIssue", None)
    observation["networkRequestedUtc"] = iso_utc(now)
    db.execute(
        "UPDATE lti_guest_bindings SET uid = ?, student = ?, state = 'verified' WHERE cert_id = ?",
        (uid, payload["student"], cert_id),
    )
    observation["networkWorkStarted"] = True
    db.execute(
        "UPDATE device_campaign SET guest_observation = ? WHERE device_id = ?",
        (json.dumps(observation), device_id),
    )
    # Сверка готовности, сделанная до привязки LTI, относилась к ручной записи.
    db.execute(
        "UPDATE device_readiness SET guest_confirmed = 0 WHERE device_id = ?",
        (device_id,),
    )
    return (HTTPStatus.NO_CONTENT if network_work_acknowledged(db, device_id, observation, now)
            else HTTPStatus.ACCEPTED)
