import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import timedelta, timezone
from http.client import HTTPConnection, RemoteDisconnected
from http.server import ThreadingHTTPServer
from importlib.util import find_spec
from io import BytesIO
import json
import os
from pathlib import Path
from socket import AF_UNIX, SOCK_STREAM, socket
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import Mock, patch
from zipfile import ZipFile

from exam_controller.application.teacher import teacher_dispatch
from exam_controller.artifacts.uploads import DiagnosticStore
from exam_controller.contracts.clock import utc_now
from exam_controller.contracts.constants import DIAGNOSTICS_PATH, ENROLLMENT_PATH, MAX_BODY, MAX_DIAGNOSTICS_BODY, LTI_BINDING_PATH, LTI_CERTIFICATE_PATH, POLL_PATH, READINESS_TIMEOUT, TEACHER_PATH, TEACHER_PROXY_HEADER, MAX_RECOVERY_BODY, RECOVERY_CIPHERTEXT_BYTES, RECOVERY_KEY_PATH
from exam_controller.contracts.validation import iso_utc, parse_utc
from exam_controller.devices.readiness import confirm_guest, status
from exam_controller.devices.registry import assign, register
from exam_controller.identity.certificates import GuestCertificateIssuer, bind_lti_certificate, revoke_lti_certificate
from exam_controller.identity.enrollment import DiagnosticEnrollment, EnrollmentSlot, WazuhEnrollment, WazuhEnrollmentError, enrollment_receipt
from exam_controller.persistence.database import connect, migrate_assignment_history, read_teacher_proxy_token
from exam_controller.persistence.schema import DIAGNOSTIC_ENROLLMENT_SCHEMA, SCHEMA
from exam_controller.presentation.readiness import readiness_table
from exam_controller.transport.http import PollHandler
from exam_controller.contracts import clock as controller_clock
from exam_controller.transport.teacher_socket import MAX_TEACHER_REQUEST, serve_teacher


class ControllerTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "controller.sqlite3"
        with closing(connect(self.path, create=True)) as db, db:
            db.executescript(SCHEMA)
            self.token = register(db, "pc-01")
            db.execute("INSERT INTO exam_windows (exam_id, started_utc, ends_utc, ended_utc) VALUES (?, ?, ?, NULL)",
                       ("exam-a", "2026-01-01T00:00:00.000Z", "2027-01-01T00:00:00.000Z"))
        self.start_server()
        self.addCleanup(self.stop_server)

    def start_server(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), PollHandler)
        self.server.db_path = self.path
        self.thread = Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02})
        self.thread.start()

    def stop_server(self):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()

    def send(self, payload, token=None, *, path=POLL_PATH, headers=None, source_ip=None):
        headers = {"Content-Type": "application/json; charset=utf-8", **(headers or {})}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        source_address = (source_ip, 0) if source_ip else None
        with closing(HTTPConnection(*self.server.server_address, timeout=2, source_address=source_address)) as client:
            client.request("POST", path, payload, headers)
            response = client.getresponse()
            self.assertEqual("no-store", response.getheader("Cache-Control"))
            self.response_headers = dict(response.getheaders())
            body = response.read()
            return response.status, json.loads(body) if body else None

    def poll(self, result=None, *, device_id="pc-01", token=None, readiness=None, client=None):
        payload = {"deviceId": device_id, "result": result}
        if readiness is not None:
            payload["readiness"] = readiness
        if client is not None:
            payload["client"] = client
        return self.send(json.dumps(payload), token or self.token)

    def get(self, path=TEACHER_PATH, *, headers=None):
        with closing(HTTPConnection(*self.server.server_address, timeout=2)) as client:
            client.request("GET", path, headers=headers or {})
            response = client.getresponse()
            return response.status, dict(response.getheaders()), response.read().decode("utf-8")

    def test_recovery_key_requires_registered_caller_and_exact_configured_key(self):
        key_id = "a" * 64
        encoded = base64.b64encode(b"\x9c" * RECOVERY_CIPHERTEXT_BYTES).decode("ascii")
        receipt = {"deviceId": "pc-01", "keyId": key_id, "encrypted": encoded}

        def send(body=receipt, token=self.token):
            return self.send(json.dumps(body), token, path=RECOVERY_KEY_PATH)

        self.assertEqual(404, send()[0])
        self.server.recovery_key_id = key_id
        self.assertEqual(401, send(token=None)[0])
        self.assertEqual(401, send(token="x" * 43)[0])
        with closing(connect(self.path)) as db, db:
            second_token = register(db, "pc-02")
        self.assertEqual(401, send(token=second_token)[0])
        self.assertEqual(403, send({**receipt, "keyId": "b" * 64})[0])
        for invalid in (
            {**receipt, "password": "synthetic-password"},
            {**receipt, "encrypted": "synthetic-password"},
            {**receipt, "encrypted": encoded + "="},
            {**receipt, "keyId": key_id.upper()},
            {**receipt, "encrypted": base64.b64encode(b"\x9c" * (RECOVERY_CIPHERTEXT_BYTES - 1)).decode("ascii")},
        ):
            self.assertEqual(400, send(invalid)[0])
        self.assertEqual(400, self.send(json.dumps(receipt)[:-1] + ', "deviceId":"pc-02"}', self.token,
                                        path=RECOVERY_KEY_PATH)[0])
        self.assertEqual(413, self.send("x" * (MAX_RECOVERY_BODY + 1), self.token, path=RECOVERY_KEY_PATH)[0])
        self.assertEqual(415, self.send(json.dumps(receipt), self.token, path=RECOVERY_KEY_PATH,
                                        headers={"Content-Type": "text/plain"})[0])
        for header, value, expected in (
            ("Content-Length", "0", 400),
            ("Authorization", f"Bearer {self.token}", 401),
            ("Transfer-Encoding", "chunked", 400),
        ):
            with closing(HTTPConnection(*self.server.server_address, timeout=2)) as conn:
                conn.putrequest("POST", RECOVERY_KEY_PATH)
                conn.putheader("Authorization", f"Bearer {self.token}")
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Content-Length", "0")
                conn.putheader(header, value)
                conn.endheaders()
                self.assertEqual(expected, conn.getresponse().status)
        self.assertEqual(404, self.get(RECOVERY_KEY_PATH, headers={"Authorization": f"Bearer {self.token}"})[0])
        with closing(connect(self.path, read_only=True)) as db:
            self.assertEqual(0, db.execute("SELECT count(*) FROM device_recovery_keys").fetchone()[0])

    def test_recovery_key_concurrent_retry_preserves_original_ciphertext(self):
        self.server.recovery_key_id = "a" * 64
        first = b"\x78" * RECOVERY_CIPHERTEXT_BYTES
        second = b"\x9a" * RECOVERY_CIPHERTEXT_BYTES

        def send(ciphertext, token=self.token):
            receipt = {"deviceId": "pc-01", "keyId": self.server.recovery_key_id,
                       "encrypted": base64.b64encode(ciphertext).decode("ascii")}
            return self.send(json.dumps(receipt), token, path=RECOVERY_KEY_PATH)

        with ThreadPoolExecutor(max_workers=2) as pool:
            attempts = dict(zip((first, second), pool.map(send, (first, second))))
        self.assertEqual([204, 409], sorted(status for status, _ in attempts.values()))
        original, = (value for value, response in attempts.items() if response == (204, None))
        conflicting, = (value for value in attempts if value != original)
        with closing(connect(self.path)) as db, db:
            rotated = register(db, "pc-01", rotate=True)
            row, = db.execute("SELECT device_id, key_id, ciphertext FROM device_recovery_keys").fetchall()
            self.assertEqual(("pc-01", self.server.recovery_key_id, original), tuple(row))
        self.assertEqual(401, send(original)[0])
        self.assertEqual((204, None), send(original, rotated))
        self.assertEqual(409, send(conflicting, rotated)[0])

    def enable_teacher_panel(self):
        self.server.teacher_proxy_token = "a" * 64
        return {TEACHER_PROXY_HEADER: self.server.teacher_proxy_token}

    def assign(self, exam_id):
        with closing(connect(self.path)) as db, db:
            now = controller_clock.utc_now()
            db.execute("INSERT OR IGNORE INTO device_boots VALUES (?, ?, ?, ?)",
                       ("pc-01", iso_utc(now - timedelta(seconds=15)), iso_utc(now), iso_utc(now)))
            db.commit()
            return assign(db, "pc-01", exam_id)

    def status(self, device_id="pc-01"):
        with closing(connect(self.path)) as db, db:
            return status(db, device_id, 45)

    def confirm(self, readiness):
        with closing(connect(self.path)) as db, db:
            return confirm_guest(db, "pc-01", readiness["revision"], readiness["bootUtc"], readiness["guestSessionId"])

    def clock(self, timestamp):
        clock = patch("exam_controller.contracts.clock.utc_now", return_value=parse_utc(timestamp))
        self.addCleanup(clock.stop)
        return clock.start()

    def teacher(self, action, *, exam_id="exam-a", automatic_lti_exams=(), **fields):
        if action == "exam":
            with closing(connect(self.path)) as db, db:
                now = controller_clock.utc_now()
                for row in db.execute("SELECT device_id FROM devices").fetchall():
                    db.execute("INSERT OR IGNORE INTO device_boots VALUES (?, ?, ?, ?)",
                               (row["device_id"], iso_utc(now - timedelta(seconds=15)), iso_utc(now), iso_utc(now)))
        return teacher_dispatch(self.path, 10, "test-release", 20, {
            "action": action, "examId": exam_id, "version": "test-release", **fields,
        }, automatic_lti_exams=automatic_lti_exams)

    def observe_guest(self, clock, report, target, guest_state, *, device_id="pc-01", token=None, network_phase="work"):
        # Эта фикстура подтверждает эффективную фазу Windows; pending проверяется отдельно.
        client = {"guestState": guest_state, "installation": None, "alert": None}
        if guest_state == "present" and network_phase is not None:
            client["networkPhase"] = network_phase
        response = self.poll(report, device_id=device_id, token=token, readiness={
            **target, "guestSessionId": None if guest_state == "absent" else target["guestSessionId"],
            "machineReady": True, "observedUtc": iso_utc(clock.return_value),
        }, client=client)
        self.assertEqual(200, response[0])

    def test_owner_support_and_recovery_use_authenticated_fresh_status(self):
        clock = self.clock("2026-12-08T08:30:00.000Z")
        active = self.assign("exam-a")
        report = {**active, "outcome": "blocked", "reason": "guest-still-present",
                  "fullReady": False, "observedUtc": iso_utc(clock.return_value)}
        support = {"computerName": "DESKTOP-SUPPORT", "autoLogon": "disabled", "console": "unknown",
                   "sshFingerprint": "SHA256:" + "A" * 43}
        client = {"guestState": None, "installation": None, "alert": None, "support": support}

        def owner(action, **fields):
            return teacher_dispatch(self.path, 10, "test-release", 10, {
                "action": action, "examId": "exam-a", "version": "test-release", "deviceId": "pc-01", **fields,
            })

        with closing(HTTPConnection(*self.server.server_address, timeout=2)) as http:
            http.request("POST", POLL_PATH, json.dumps({"deviceId": "pc-01", "result": report, "client": client}),
                         {"Content-Type": "application/json", "Authorization": f"Bearer {self.token}"})
            response = http.getresponse()
            self.assertEqual(200, response.status)
            self.assertEqual("1", response.getheader("X-ExamLab-Support"))
            self.assertEqual({"deviceId": "pc-01", **active}, json.loads(response.read()))
        self.assertNotIn("support", self.teacher("details", deviceId="pc-01"))
        self.assertEqual("DESKTOP-SUPPORT", owner("details")["support"]["computerName"])
        self.assertEqual(support["sshFingerprint"], owner("details")["support"]["sshFingerprint"])
        self.assertFalse(owner("details")["canRecoverNormal"])
        with self.assertRaises(PermissionError):
            self.teacher("recover-normal", deviceId="pc-01", revision=active["revision"])
        with self.assertRaises(ValueError):
            owner("recover-normal", revision=active["revision"])

        support["console"] = "guest-present"
        self.assertEqual(401, self.poll(report, client=client, token="x" * 43)[0])
        self.assertEqual(400, self.poll(report, client={**client, "support": {**support, "password": "synthetic"}})[0])
        self.assertFalse(owner("details")["canRecoverNormal"])
        self.assertEqual(200, self.poll(report, client=client)[0])
        self.assertTrue(owner("details")["canRecoverNormal"])
        self.assertEqual(200, self.poll(report)[0])
        self.assertIsNone(owner("details")["support"])
        self.assertEqual(200, self.poll(report, client=client)[0])
        clock.return_value += timedelta(seconds=READINESS_TIMEOUT)
        with self.assertRaises(ValueError):
            owner("recover-normal", revision=active["revision"])
        self.assertEqual(200, self.poll(report, client=client)[0])
        with self.assertRaises(ValueError):
            owner("recover-normal", revision=active["revision"] + 1)
        self.assertEqual("normal", owner("recover-normal", revision=active["revision"])["mode"])
        self.assertEqual("normal", self.poll()[1]["mode"])

    def test_tui_roster_reset_retains_registration_and_requires_new_installation(self):
        clock = self.clock("2026-12-09T08:30:00.000Z")
        support = {"computerName": "DESKTOP-SUPPORT", "adminName": "Аудитория-13",
                   "autoLogon": "enabled", "console": "guest-absent"}
        client = {"guestState": None, "alert": None, "support": support,
                  "installation": {"version": "test-release", "completedUtc": iso_utc(clock.return_value)}}
        self.assertEqual(200, self.poll(client=client)[0])
        self.assertEqual("Аудитория-13", self.teacher("list")["places"][0]["displayName"])
        with closing(connect(self.path)) as db, db:
            db.execute("INSERT INTO teacher_roster VALUES (1, ?)", (iso_utc(clock.return_value),))
        self.assertEqual(200, self.poll(client=client)[0])
        self.assertEqual([], self.teacher("list")["places"])
        self.assertEqual("pc-01", self.teacher("details", deviceId="pc-01")["deviceId"])
        clock.return_value += timedelta(seconds=1)
        client["installation"]["completedUtc"] = iso_utc(clock.return_value)
        self.assertEqual(200, self.poll(client=client)[0])
        self.assertEqual("pc-01", self.teacher("list")["places"][0]["deviceId"])

    def test_recovery_refuses_an_exam_whose_machine_was_ready(self):
        clock = self.clock("2026-12-08T08:30:00.000Z")
        active = self.assign("exam-a")
        report = {**active, "outcome": "source-applied", "reason": "machine-policies-only",
                  "fullReady": False, "observedUtc": iso_utc(clock.return_value)}
        readiness = {"revision": active["revision"], "bootUtc": "2026-12-08T08:00:00.000Z",
                     "observedUtc": iso_utc(clock.return_value), "machineReady": True, "guestSessionId": None}
        support = {"computerName": "DESKTOP-SUPPORT", "autoLogon": "disabled", "console": "guest-absent"}
        client = {"guestState": "absent", "installation": None, "alert": None, "support": support}
        self.assertEqual(200, self.poll(report, readiness=readiness, client=client)[0])
        with self.assertRaises(ValueError):
            teacher_dispatch(self.path, 10, "test-release", 10, {
                "action": "recover-normal", "examId": "exam-a", "version": "test-release",
                "deviceId": "pc-01", "revision": active["revision"],
            })

    def lti_seats(self, clock):
        with closing(connect(self.path)) as db, db:
            second_token = register(db, "pc-02")
        self.teacher("exam", devices=["pc-01", "pc-02"])
        report = {
            "revision": 2, "examId": "exam-a", "mode": "exam", "outcome": "source-applied",
            "reason": "machine-policies-only", "fullReady": False, "observedUtc": iso_utc(clock.return_value),
        }
        first = {"revision": 2, "bootUtc": "2026-11-24T17:00:00.000Z", "guestSessionId": "guest-a"}
        second = {**first, "guestSessionId": "guest-b"}
        self.observe_guest(clock, report, first, "present")
        self.observe_guest(clock, report, second, "present", device_id="pc-02", token=second_token)
        return report, first, second, second_token

    def lti_certificate(self, target, cert_serial, *, device_id="pc-01", minutes=15):
        cert_id = "a" * 64 + ":" + cert_serial
        with closing(connect(self.path)) as db, db:
            bind_lti_certificate(db, cert_id, "exam-a", device_id, target, minutes=minutes)
        return cert_id

    def lti_payload(self, cert_id, uid_character, student):
        return {"certId": cert_id, "uid": "gw-" + uid_character * 64 + "@example.invalid",
                "examId": "exam-a", "student": student}

    def post_lti(self, payload, token="d" * 64):
        return self.send(json.dumps(payload), token, path=LTI_BINDING_PATH)[0]

    def test_lti_handoff_waits_for_fresh_same_guest_work_ack(self):
        self.server.lti_binding_token = "d" * 64
        clock = self.clock("2026-11-24T17:00:15.000Z")
        report, first, second, token = self.lti_seats(clock)
        clock.return_value += timedelta(seconds=1)
        self.observe_guest(clock, report, first, "present", network_phase="login")
        cert_id = self.lti_certificate(first, "01")
        payload = self.lti_payload(cert_id, "a", "Студент Moodle")
        self.assertEqual(202, self.post_lti(payload))
        status, body = self.send(json.dumps(payload), "d" * 64, path=LTI_BINDING_PATH)
        self.assertEqual((202, {"state": "network-phase-pending"}), (status, body))
        self.assertTrue(self.teacher("details", deviceId="pc-01")["networkPhasePending"])
        # Работа другого места и повтор старого timestamp не подтверждают этот Guest.
        self.observe_guest(clock, report, second, "present", device_id="pc-02", token=token)
        self.observe_guest(clock, report, first, "present")
        self.assertEqual(202, self.post_lti(payload))
        clock.return_value += timedelta(seconds=1)
        self.observe_guest(clock, report, first, "present")
        self.assertEqual(204, self.post_lti(payload))
        self.assertFalse(self.teacher("details", deviceId="pc-01")["networkPhasePending"])

    def guest_issuer_fixture(self, clock):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        ca_path = self.path.parent / "issuer"
        ca_path.mkdir(mode=0o700)
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test Guest CA")])
        ca = (
            x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
            .serial_number(1).not_valid_before(clock.return_value - timedelta(days=1))
            .not_valid_after(clock.return_value + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .sign(ca_key, hashes.SHA256())
        )
        for name, data in {
            "client-ca.crt": ca.public_bytes(serialization.Encoding.PEM),
            "client-ca.key": ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()),
        }.items():
            path = ca_path / name
            path.write_bytes(data)
            path.chmod(0o600)

        def make_csr(key):
            return (x509.CertificateSigningRequestBuilder()
                    .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "ExamLab Guest")]))
                    .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                    .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode("ascii"))

        guest_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return ca_path, ca, make_csr, guest_key

    @unittest.skipUnless(find_spec("cryptography") is not None, "Optional Guest CA requires cryptography")
    def test_selected_gateway_uses_only_alias_and_controller_issued_certificate(self):
        clock = self.clock("2026-11-24T17:00:15.000Z")
        now = iso_utc(clock.return_value)
        boot = "2026-11-24T17:00:00.000Z"
        report = {"revision": 1, "examId": None, "mode": "normal", "outcome": "applied",
                  "reason": None, "fullReady": False, "observedUtc": now}
        readiness = {"revision": 1, "bootUtc": boot, "guestSessionId": None,
                     "observedUtc": now, "machineReady": False}
        client = {"installation": {"version": "test-release", "completedUtc": boot},
                  "guestState": "absent", "alert": None, "support": {
                      "computerName": "PC-01", "console": "guest-absent",
                      "autoLogon": "disabled", "usersSignedOut": True}}
        self.assertEqual(200, self.poll(report, readiness=readiness, client=client)[0])
        alias = "strict-selected"
        start = teacher_dispatch(self.path, 10, "test-release", 20, {
            "action": "exam", "examId": alias, "version": "test-release", "devices": ["pc-01"],
        }, selected_lti=True)
        scope = start["selectedId"]
        self.assertNotEqual(alias, scope)
        target = {"revision": 2, "bootUtc": boot, "guestSessionId": "guest-a"}
        current = {**report, "examId": scope, "revision": 2, "mode": "exam",
                   "outcome": "source-applied", "reason": "machine-policies-only"}
        clock.return_value += timedelta(seconds=1)
        self.observe_guest(clock, current, target, "present")
        ca_path, _, make_csr, guest_key = self.guest_issuer_fixture(clock)
        self.server.lti_issuer = GuestCertificateIssuer(ca_path)
        self.server.automatic_lti_exams = set()
        self.server.lti_binding_token = "d" * 64
        request = {"deviceId": "pc-01", "examId": scope, **target, "csr": make_csr(guest_key)}
        self.assertEqual(200, self.send(json.dumps(request), self.token, path=LTI_CERTIFICATE_PATH)[0])
        with closing(connect(self.path)) as db, db:
            issued = db.execute("SELECT * FROM lti_issued_certificates").fetchone()
            db.execute("DELETE FROM lti_issued_certificates")
        claim = {**self.lti_payload(issued["cert_id"], "a", "Студент Moodle"), "examId": alias}
        self.assertEqual(409, self.post_lti(claim))
        with closing(connect(self.path)) as db, db:
            db.execute("INSERT INTO lti_issued_certificates VALUES (?, ?, ?, ?)", tuple(issued))
        for wrong in (scope, "strict-selected-other", "exam-a"):
            self.assertEqual(409, self.post_lti({**claim, "examId": wrong}))
        self.assertEqual(204, self.post_lti(claim))
        self.assertEqual("Студент Moodle", self.teacher("details", exam_id=scope, deviceId="pc-01")["sessionStudent"])
        self.teacher("end-exam", exam_id=scope)
        self.assertEqual(409, self.post_lti(claim))

    @unittest.skipUnless(find_spec("cryptography") is not None, "Optional Guest CA requires cryptography")
    def test_guest_certificate_is_scoped_idempotent_and_client_only(self):
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import rsa

        clock = self.clock("2026-11-24T17:00:15.000Z")
        report, first, second, second_token = self.lti_seats(clock)
        ca_path, ca, make_csr, guest_key = self.guest_issuer_fixture(clock)
        request = {"deviceId": "pc-01", "examId": "exam-a", **first, "csr": make_csr(guest_key)}

        def send(request_body, token=self.token):
            return self.send(json.dumps(request_body), token, path=LTI_CERTIFICATE_PATH)

        self.assertEqual(404, send(request)[0])
        self.server.lti_issuer = GuestCertificateIssuer(ca_path)
        self.server.automatic_lti_exams = {"exam-a"}
        self.server.lti_binding_token = "d" * 64
        self.assertEqual(401, send(request, token=second_token)[0])
        self.assertEqual(403, send({**request, "examId": "unconfigured-exam"})[0])
        self.assertEqual(409, send({**request, "guestSessionId": "another-guest"})[0])
        self.assertEqual(400, send({**request, "csr": "invalid"})[0])
        with ThreadPoolExecutor(max_workers=2) as pool:
            issued, retry = list(pool.map(send, [request, request]))
        self.assertEqual(200, issued[0])
        self.assertEqual(issued, retry)
        # Pending admission cannot keep fetching its old certificate after the deadline.
        with closing(connect(self.path)) as db, db:
            end = db.execute("SELECT ends_utc FROM exam_windows WHERE exam_id = 'exam-a'").fetchone()[0]
            db.execute("UPDATE exam_windows SET ends_utc = ? WHERE exam_id = 'exam-a'", (iso_utc(clock.return_value),))
        self.assertEqual(409, send(request)[0])
        # Restore the fixture's open window for the separate identity/renewal checks below.
        with closing(connect(self.path)) as db, db:
            db.execute("UPDATE exam_windows SET ends_utc = ? WHERE exam_id = 'exam-a'", (end,))
        leaf = x509.load_der_x509_certificate(base64.b64decode(issued[1]["leaf"]))
        self.assertEqual(ca, x509.load_der_x509_certificate(base64.b64decode(issued[1]["issuer"])))
        leaf.verify_directly_issued_by(ca)
        self.assertEqual(guest_key.public_key(), leaf.public_key())
        self.assertFalse(leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        self.assertEqual([x509.ExtendedKeyUsageOID.CLIENT_AUTH],
                         list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value))
        replacement = make_csr(rsa.generate_private_key(public_exponent=65537, key_size=2048))
        self.assertEqual(409, send({**request, "csr": replacement})[0])
        manual_id = self.lti_certificate(second, "02", device_id="pc-02")
        self.assertEqual(409, self.post_lti(self.lti_payload(manual_id, "b", "Ручной сертификат")))
        serial = leaf.serial_number.to_bytes((leaf.serial_number.bit_length() + 7) // 8, "big").hex().upper()
        cert_id = f"{self.server.lti_issuer.issuer_id}:{serial}"
        self.assertEqual(204, self.post_lti(self.lti_payload(cert_id, "a", "Студент Moodle")))
        self.assertEqual("Студент Moodle", self.teacher("details", deviceId="pc-01")["sessionStudent"])
        clock.return_value += timedelta(minutes=13)
        report = {**report, "observedUtc": iso_utc(clock.return_value)}
        self.observe_guest(clock, report, first, "present")
        renewed_status, renewed = send(request)
        self.assertEqual(200, renewed_status)
        self.assertNotEqual(issued[1]["leaf"], renewed["leaf"])
        renewed_leaf = x509.load_der_x509_certificate(base64.b64decode(renewed["leaf"]))
        self.assertEqual(guest_key.public_key(), renewed_leaf.public_key())
        self.assertEqual("Студент Moodle", self.teacher("details", deviceId="pc-01")["sessionStudent"])
        self.assertEqual((200, renewed), send(request))
        # Старый TLS-сертификат остаётся пригодным до его исходного срока.
        self.assertEqual(204, self.post_lti(self.lti_payload(cert_id, "a", "Студент Moodle")))
        self.teacher("end-exam")
        self.assertEqual(409, self.post_lti(self.lti_payload(cert_id, "a", "Студент Moodle")))
        clock.return_value += timedelta(minutes=13)
        report = {**report, "observedUtc": iso_utc(clock.return_value)}
        self.observe_guest(clock, report, first, "present")
        after_end_status, after_end = send(request)
        self.assertEqual(200, after_end_status)
        self.assertNotEqual(renewed["leaf"], after_end["leaf"])
        self.assertEqual("Студент Moodle", self.teacher("details", deviceId="pc-01")["sessionStudent"])
        # Новое назначение/сертификат после окончания запрещены, продление verified сохранено.
        new_guest = {**first, "guestSessionId": "late-guest"}
        clock.return_value += timedelta(seconds=1)
        self.observe_guest(clock, report, new_guest, "present")
        self.assertEqual(409, send({**request, "guestSessionId": "late-guest"})[0])
        self.observe_guest(clock, report, first, "present")
        clock.return_value += timedelta(seconds=1)
        self.observe_guest(clock, report, first, "absent")
        self.assertEqual(409, send(request)[0])
        self.assertEqual(409, self.post_lti(self.lti_payload(cert_id, "a", "Студент Moodle")))

    def test_lti_binding_opt_in_exact_exit_submission_and_normal_without_roster(self):
        clock = self.clock("2026-11-24T17:00:15.000Z")
        report, first, second, _ = self.lti_seats(clock)
        a = self.lti_payload(self.lti_certificate(first, "01"), "a", "Первый студент LTI")
        b = self.lti_payload(self.lti_certificate(second, "02", device_id="pc-02"), "b", "Второй студент LTI")
        self.assertEqual(404, self.post_lti(a))
        self.server.lti_binding_token = "d" * 64
        self.assertEqual(401, self.post_lti(a, self.token))
        self.assertEqual(400, self.post_lti({**a, "deviceId": "pc-02"}))
        self.assertEqual(409, self.post_lti({**a, "examId": "exam-b"}))
        self.assertEqual(409, self.post_lti({**a, "examId": "strict-selected"}))
        self.assertEqual(409, self.post_lti({**a, "certId": "b" * 64 + ":01"}))
        self.assertEqual(204, self.post_lti(a))
        self.assertEqual(204, self.post_lti({**a, "student": "Повтор не меняет имя"}))
        self.assertEqual(204, self.post_lti(b))
        one = self.teacher("details", deviceId="pc-01")
        self.assertEqual(a["student"], one["sessionStudent"])
        self.assertEqual("lti", one["sessionStudentSource"])
        self.assertIsNone(one["student"])
        self.assertFalse(one["guestReady"])
        self.assertNotIn(a["uid"], json.dumps(one))
        self.teacher("guest", deviceId="pc-01", target=first, checks=["file", "project", "wazuh"])
        self.teacher("guest", deviceId="pc-02", target=second, checks=["file", "project", "wazuh"])
        clock.return_value += timedelta(seconds=1)
        self.observe_guest(clock, report, first, "absent")
        self.assertEqual(409, self.post_lti(a))
        one, two = self.teacher("list")["places"]
        ended = {**first, "student": a["student"], "exitedUtc": iso_utc(clock.return_value), "source": "lti"}
        self.assertEqual(ended, one["lastGuestExit"])
        self.assertTrue(one["canSubmitAfterExit"])
        self.assertTrue(two["guestReady"])
        self.assertEqual(b["student"], two["sessionStudent"])
        self.teacher("submit", deviceId="pc-01", target=first)
        result = self.teacher("normal", devices="*", targets={"pc-01": first})
        self.assertEqual(["pending", "blocked"], [row["status"] for row in result])
        one, two = self.teacher("list")["places"]
        self.assertEqual(("normal", ended, True), (one["assignedMode"], one["lastGuestExit"], one["submitted"]))
        self.assertEqual("lti", one["submissionSource"])
        self.assertEqual(("exam", b["student"], True), (two["assignedMode"], two["sessionStudent"], two["guestReady"]))

    def test_lti_automatic_exam_requires_signed_identity_even_with_legacy_roster(self):
        clock = self.clock("2026-11-24T17:00:15.000Z")
        report, target, _, _ = self.lti_seats(clock)
        checks = ["file", "project", "wazuh"]
        self.teacher("bind", deviceId="pc-01", student="Учебная запись")
        self.teacher("guest", deviceId="pc-01", target=target, checks=checks)
        self.teacher("submit", deviceId="pc-01", target=target)

        def automatic(action, **fields):
            return self.teacher(action, automatic_lti_exams={"exam-a"}, **fields)

        row = automatic("details", deviceId="pc-01")
        self.assertIsNone(row["student"])
        self.assertIsNone(row["sessionStudent"])
        self.assertFalse(row["submitted"] or row["guestReady"] or row["device"]["readiness"]["guestReady"])
        for action, fields in (("bind", {"student": "Другая запись"}), ("move", {"destination": "pc-02"}),
                               ("guest", {"target": target, "checks": checks}), ("submit", {"target": target})):
            with self.subTest(action=action), self.assertRaisesRegex(ValueError, "Moodle"):
                automatic(action, deviceId="pc-01", **fields)

        clock.return_value += timedelta(seconds=1)
        self.observe_guest(clock, report, target, "absent")
        result = automatic("normal", devices=["pc-01"], targets={"pc-01": target})
        self.assertEqual("blocked", result[0]["status"])

        clock.return_value += timedelta(seconds=1)
        second = {**target, "guestSessionId": "guest-new"}
        self.observe_guest(clock, report, second, "present")
        self.teacher("guest", deviceId="pc-01", target=second, checks=checks)
        claim = self.lti_payload(self.lti_certificate(second, "01"), "a", "Студент Moodle")
        self.server.lti_binding_token = "d" * 64
        self.assertEqual(204, self.post_lti(claim))
        row = automatic("details", deviceId="pc-01")
        self.assertEqual((claim["student"], "lti", False),
                         (row["sessionStudent"], row["sessionStudentSource"], row["guestReady"]))
        automatic("guest", deviceId="pc-01", target=second, checks=checks)
        self.assertTrue(automatic("details", deviceId="pc-01")["guestReady"])

    def test_lti_conflict_does_not_replace_uid_and_new_guest_cannot_reuse_certificate(self):
        clock = self.clock("2026-11-24T17:00:15.000Z")
        report, first, second, _ = self.lti_seats(clock)
        self.server.lti_binding_token = "d" * 64
        a = self.lti_payload(self.lti_certificate(first, "01"), "a", "Первый студент LTI")
        b = self.lti_payload(self.lti_certificate(second, "02", device_id="pc-02"), "a", "Первый студент LTI")
        self.assertEqual(204, self.post_lti(a))
        self.assertEqual(409, self.post_lti(b))
        one, two = self.teacher("list")["places"]
        for seat in (one, two):
            self.assertEqual("conflict", seat["sessionIdentityStatus"])
            self.assertIsNone(seat["sessionStudent"])
            self.assertFalse(seat["guestReady"])
        self.assertEqual(409, self.post_lti(a))
        clock.return_value += timedelta(seconds=1)
        replacement = {**first, "guestSessionId": "guest-c"}
        self.observe_guest(clock, report, replacement, "present")
        self.assertEqual(409, self.post_lti(a))
        with self.assertRaisesRegex(ValueError, "Сертификат уже использован"):
            self.lti_certificate(replacement, "01")
        c = self.lti_payload(self.lti_certificate(replacement, "03"), "c", "Третий студент LTI")
        self.assertEqual(204, self.post_lti(c))
        self.assertEqual(409, self.post_lti({**c, "uid": "gw-" + "d" * 64 + "@example.invalid"}))
        changed = self.teacher("details", deviceId="pc-01")
        self.assertEqual("conflict", changed["sessionIdentityStatus"])
        self.assertIsNone(changed["sessionStudent"])
        self.assertEqual(409, self.post_lti(c))

    def test_lti_stale_expired_revoked_and_local_override_fail_closed(self):
        clock = self.clock("2026-11-24T17:00:15.000Z")
        report, first, second, second_token = self.lti_seats(clock)
        self.server.lti_binding_token = "d" * 64
        self.teacher("bind", deviceId="pc-01", student="Ручная запись")
        self.teacher("guest", deviceId="pc-01", target=first, checks=["file", "project", "wazuh"])
        self.teacher("submit", deviceId="pc-01", target=first)
        a = self.lti_payload(self.lti_certificate(first, "01"), "a", "Другой студент LTI")
        b = self.lti_payload(self.lti_certificate(second, "02", device_id="pc-02", minutes=1), "b", "Студент LTI")
        clock.return_value += timedelta(seconds=READINESS_TIMEOUT)
        self.assertEqual(409, self.post_lti(a))
        with self.assertRaisesRegex(ValueError, "Сеанс Guest изменился"):
            self.lti_certificate(first, "03")
        self.observe_guest(clock, report, first, "present")
        self.assertEqual(204, self.post_lti(a))
        replaced = self.teacher("details", deviceId="pc-01")
        self.assertEqual(("Другой студент LTI", "Ручная запись"), (replaced["sessionStudent"], replaced["student"]))
        self.assertFalse(replaced["guestReady"])
        self.assertFalse(replaced["submitted"])
        clock.return_value += timedelta(seconds=20)
        self.observe_guest(clock, report, second, "present", device_id="pc-02", token=second_token)
        self.assertEqual(409, self.post_lti(b))
        clock.return_value += timedelta(seconds=1)
        stopped = {**report, "outcome": "overridden", "reason": "local-normal-source-confirmed",
                   "observedUtc": iso_utc(clock.return_value)}
        self.assertEqual(200, self.poll(stopped)[0])
        self.assertEqual(409, self.post_lti(a))
        self.assertIsNone(self.teacher("details", deviceId="pc-01")["sessionStudent"])
        with closing(connect(self.path)) as db, db:
            revoke_lti_certificate(db, b["certId"])
        self.assertEqual("revoked", self.teacher("details", deviceId="pc-02")["sessionIdentityStatus"])
        self.assertEqual(409, self.post_lti(b))

    def test_lti_waits_for_explicit_exit_of_unreachable_seat_and_honors_device_token_rotation(self):
        clock = self.clock("2026-11-24T17:00:15.000Z")
        report, first, second, second_token = self.lti_seats(clock)
        self.server.lti_binding_token = "d" * 64
        a = self.lti_payload(self.lti_certificate(first, "01"), "a", "Студент LTI")
        b = self.lti_payload(self.lti_certificate(second, "02", device_id="pc-02"), "a", "Студент LTI")
        self.assertEqual(204, self.post_lti(a))
        clock.return_value += timedelta(seconds=READINESS_TIMEOUT)
        self.observe_guest(clock, report, second, "present", device_id="pc-02", token=second_token)
        self.assertEqual(409, self.post_lti(b))
        waiting = self.teacher("details", deviceId="pc-02")
        self.assertEqual("pending", waiting["sessionIdentityStatus"])
        self.assertIsNone(waiting["sessionStudent"])
        self.observe_guest(clock, report, first, "absent")
        self.assertEqual(204, self.post_lti(b))
        self.assertEqual("lti", self.teacher("details", deviceId="pc-02")["sessionStudentSource"])
        with closing(connect(self.path)) as db, db:
            register(db, "pc-02", rotate=True)
        self.assertEqual(409, self.post_lti(b))
        rotated = self.teacher("details", deviceId="pc-02")
        self.assertEqual("revoked", rotated["sessionIdentityStatus"])
        self.assertIsNone(rotated["sessionStudent"])

    def test_submit_after_observed_exit_and_targeted_normal_are_isolated_by_device(self):
        clock = self.clock("2026-11-24T17:00:15.000Z")
        with closing(connect(self.path)) as db, db:
            second_token = register(db, "pc-02")
        self.teacher("bind", deviceId="pc-01", student="Первый Студент")
        self.teacher("bind", deviceId="pc-02", student="Второй Студент")
        self.teacher("exam", devices=["pc-01", "pc-02"])
        first = {"revision": 2, "bootUtc": "2026-11-24T17:00:00.000Z", "guestSessionId": "guest-a"}
        second = {**first, "guestSessionId": "guest-b"}
        report = {
            "revision": 2, "mode": "exam", "examId": "exam-a", "outcome": "source-applied",
            "reason": "machine-policies-only", "fullReady": False, "observedUtc": iso_utc(clock.return_value),
        }
        self.observe_guest(clock, report, first, "present")
        self.observe_guest(clock, report, second, "present", device_id="pc-02", token=second_token)
        for device_id, target in (("pc-01", first), ("pc-02", second)):
            self.teacher("guest", deviceId=device_id, target=target, checks=["file", "project", "wazuh"])

        clock.return_value += timedelta(seconds=1)
        self.observe_guest(clock, report, {**first, "guestSessionId": None}, "unknown")
        self.assertIsNone(self.teacher("details", deviceId="pc-01")["lastGuestExit"])
        with self.assertRaisesRegex(ValueError, "Сеанс Guest изменился"):
            self.teacher("submit", deviceId="pc-01", target=first)
        clock.return_value += timedelta(seconds=1)
        self.observe_guest(clock, report, first, "absent")
        exited = {**first, "student": "Первый Студент", "exitedUtc": iso_utc(clock.return_value), "source": "manual"}
        first_place, second_place = self.teacher("list")["places"]
        self.assertEqual(exited, first_place["lastGuestExit"])
        self.assertEqual(exited["student"], first_place["sessionStudent"])
        self.assertEqual("manual", first_place["sessionStudentSource"])
        self.assertTrue(first_place["canSubmitAfterExit"])
        self.assertFalse(first_place["canReturnToNormal"])
        self.assertFalse(first_place["guestReady"])
        self.assertTrue(second_place["guestReady"])
        self.assertEqual("Второй Студент", second_place["sessionStudent"])
        self.assertIsNone(second_place["lastGuestExit"])
        for wrong in ({**first, "revision": 1}, {**first, "bootUtc": "2026-11-24T16:59:00.000Z"}, second):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "Сеанс Guest изменился"):
                self.teacher("submit", deviceId="pc-01", target=wrong)
        with self.assertRaisesRegex(ValueError, "Сеанс Guest изменился"):
            self.teacher("submit", deviceId="pc-02", target=first)
        self.teacher("bind", exam_id="exam-b", deviceId="pc-01", student="Первый Студент")
        with self.assertRaisesRegex(ValueError, "Сеанс Guest изменился"):
            self.teacher("submit", exam_id="exam-b", deviceId="pc-01", target=first)

        clock.return_value += timedelta(seconds=1)
        self.observe_guest(clock, report, first, "absent")
        receipt = self.teacher("submit", deviceId="pc-01", target=first)
        self.assertEqual(receipt, self.teacher("submit", deviceId="pc-01", target=first))
        current = self.teacher("details", deviceId="pc-01")
        self.assertEqual(exited, current["lastGuestExit"])
        self.assertTrue(current["submitted"])
        self.assertFalse(current["canSubmitAfterExit"])
        self.assertTrue(current["canReturnToNormal"])
        self.assertEqual(first, current["normalTarget"])
        self.assertIn("обновлённой панели", self.teacher("normal", devices=["pc-01"])[0]["reason"])
        grouped = self.teacher("normal", devices="*", targets={"pc-01": first})
        self.assertEqual(["pending", "blocked"], [row["status"] for row in grouped])
        first_place, second_place = self.teacher("list")["places"]
        self.assertEqual("normal", first_place["assignedMode"])
        self.assertEqual(exited, first_place["lastGuestExit"])
        self.assertIsNone(first_place["normalTarget"])
        self.assertEqual("exam", second_place["assignedMode"])
        self.assertTrue(second_place["guestReady"])
        self.assertFalse(second_place["submitted"])
        self.assertEqual("unchanged", self.teacher("normal", devices=["pc-01"], targets={"pc-01": first})[0]["status"])

    def test_new_guest_boot_staleness_and_seat_changes_invalidate_old_completion(self):
        clock = self.clock("2026-11-24T17:00:15.000Z")
        with closing(connect(self.path)) as db, db:
            register(db, "pc-02")
        self.teacher("bind", deviceId="pc-01", student="Учебный Студент")
        exam = self.assign("exam-a")
        target = {"revision": exam["revision"], "bootUtc": "2026-11-24T17:00:00.000Z", "guestSessionId": "guest-a"}
        report = {
            **exam, "outcome": "source-applied", "reason": "machine-policies-only",
            "fullReady": False, "observedUtc": iso_utc(clock.return_value),
        }
        self.observe_guest(clock, report, target, "present")
        self.teacher("guest", deviceId="pc-01", target=target, checks=["file", "project", "wazuh"])
        clock.return_value += timedelta(seconds=1)
        self.observe_guest(clock, report, target, "absent")
        old_exit = self.teacher("details", deviceId="pc-01")["lastGuestExit"]
        self.assertIsNotNone(old_exit)
        clock.return_value += timedelta(seconds=READINESS_TIMEOUT)
        stale = self.teacher("details", deviceId="pc-01")
        self.assertEqual(old_exit, stale["lastGuestExit"])
        self.assertEqual(READINESS_TIMEOUT, stale["connectionAgeSeconds"])
        self.assertFalse(stale["canSubmitAfterExit"])
        with self.assertRaisesRegex(ValueError, "Сеанс Guest изменился"):
            self.teacher("submit", deviceId="pc-01", target=target)
        self.observe_guest(clock, report, target, "absent")
        self.teacher("submit", deviceId="pc-01", target=target)

        replacement = {**target, "guestSessionId": "guest-b"}
        clock.return_value += timedelta(seconds=1)
        self.observe_guest(clock, report, replacement, "unknown")
        unknown = self.teacher("details", deviceId="pc-01")
        self.assertEqual(target["guestSessionId"], unknown["guestObservation"]["lastGuestSessionId"])
        self.assertFalse(unknown["submitted"])
        clock.return_value += timedelta(seconds=1)
        self.observe_guest(clock, report, replacement, "present")
        fresh = self.teacher("details", deviceId="pc-01")
        self.assertEqual(old_exit, fresh["lastGuestExit"])
        self.assertIsNone(fresh["sessionStudent"])
        self.assertFalse(fresh["submitted"])
        self.assertFalse(fresh["canReturnToNormal"])
        self.teacher("guest", deviceId="pc-01", target=replacement, checks=["file", "project", "wazuh"])
        clock.return_value += timedelta(seconds=1)
        self.observe_guest(clock, report, replacement, "absent")
        self.teacher("submit", deviceId="pc-01", target=replacement)
        with self.assertRaisesRegex(ValueError, "Сеанс Guest изменился"):
            self.teacher("submit", deviceId="pc-01", target=target)
        result = self.teacher("normal", devices=["pc-01"], targets={"pc-01": target})[0]
        self.assertEqual("blocked", result["status"])
        self.assertIn("Сеанс Guest изменился", result["reason"])
        self.teacher("bind", deviceId="pc-01", student="Другой Студент")
        self.teacher("bind", deviceId="pc-01", student="Учебный Студент")
        self.teacher("move", deviceId="pc-01", destination="pc-02")
        self.teacher("move", deviceId="pc-02", destination="pc-01")
        with self.assertRaisesRegex(ValueError, "Сеанс Guest изменился"):
            self.teacher("submit", deviceId="pc-01", target=replacement)
        self.assertFalse(self.teacher("details", deviceId="pc-01")["canSubmitAfterExit"])

        third = {**target, "guestSessionId": "guest-c"}
        clock.return_value += timedelta(seconds=1)
        self.observe_guest(clock, report, third, "present")
        self.teacher("guest", deviceId="pc-01", target=third, checks=["file", "project", "wazuh"])
        clock.return_value += timedelta(seconds=1)
        self.observe_guest(clock, report, third, "absent")
        self.teacher("submit", deviceId="pc-01", target=third)
        clock.return_value += timedelta(seconds=1)
        new_boot = iso_utc(clock.return_value)
        self.observe_guest(clock, {**report, "observedUtc": new_boot}, {**third, "bootUtc": new_boot}, "absent")
        rebooted = self.teacher("details", deviceId="pc-01")
        self.assertEqual(third["bootUtc"], rebooted["lastGuestExit"]["bootUtc"])
        self.assertFalse(rebooted["canSubmitAfterExit"])
        self.assertFalse(rebooted["submitted"])
        self.assertFalse(rebooted["canReturnToNormal"])

    def test_local_normal_recovery_keeps_override_and_closes_old_exam(self):
        clock = self.clock("2026-11-24T17:00:15.000Z")
        active = self.assign("exam-a")
        applied = {
            **active, "outcome": "source-applied", "reason": "machine-policies-only",
            "fullReady": False, "observedUtc": iso_utc(clock.return_value),
        }
        self.assertEqual(200, self.poll(applied)[0])
        clock.return_value += timedelta(seconds=1)
        override = {
            **applied, "outcome": "overridden", "reason": "local-normal-source-confirmed",
            "observedUtc": iso_utc(clock.return_value),
        }
        self.assertEqual((200, {"deviceId": "pc-01", **active}), self.poll(override))
        recovered = self.teacher("details", deviceId="pc-01")
        self.assertTrue(recovered["canReturnToNormal"])
        self.assertIsNone(recovered["normalTarget"])
        self.assertTrue(recovered["canReturnToNormal"])
        clock.return_value += timedelta(seconds=1)
        self.assertEqual(200, self.poll({**applied, "observedUtc": iso_utc(clock.return_value)})[0])
        self.assertEqual("overridden", self.status()["latestReport"]["outcome"])
        self.assertEqual(200, self.poll(override)[0])
        self.assertEqual("pending", self.teacher("normal", devices=["pc-01"])[0]["status"])
        self.assertEqual("normal", self.poll(override)[1]["mode"])
        self.assertEqual("pending", self.teacher("exam", devices=["pc-01"])[0]["status"])
        reassigned = self.poll(override)[1]
        self.assertEqual("exam-a", reassigned["examId"])
        self.assertGreater(reassigned["revision"], active["revision"])

    def test_teacher_socket_accepts_full_group_and_rejects_oversized_request(self):
        device_ids = [f"pc-{number:061d}" for number in range(100)]
        target = {
            "revision": 2_147_483_647, "bootUtc": "2026-11-24T17:00:00.000Z",
            "guestSessionId": "a" * 64,
        }
        request = {
            "action": "normal", "examId": "e" * 64, "version": "test-release", "devices": device_ids,
            "targets": dict.fromkeys(device_ids, target),
        }
        payload = json.dumps(request).encode()
        self.assertGreater(len(payload), 8192)
        self.assertLess(len(payload), MAX_TEACHER_REQUEST)
        socket_path = self.path.with_suffix(".sock")
        uid = os.getuid()

        def exchange(size):
            with socket(AF_UNIX, SOCK_STREAM) as client:
                client.connect(str(socket_path))
                client.sendall(payload.ljust(size - 1) + b"\n")
                with client.makefile("rb") as stream:
                    return json.loads(stream.readline())

        def dispatch(peer_uid, request):
            return teacher_dispatch(self.path, uid, "test-release", peer_uid, request)

        with serve_teacher(socket_path, (uid,), dispatch):
            result = exchange(MAX_TEACHER_REQUEST)["result"]
            self.assertEqual(device_ids, [row["deviceId"] for row in result])
            self.assertTrue(all(row["status"] == "blocked" for row in result))
            self.assertEqual({"error": "Недопустимый размер запроса TUI"}, exchange(MAX_TEACHER_REQUEST + 1))

    def test_registration_assignment_and_restart(self):
        self.assertEqual("never", self.status()["connection"])
        self.assertEqual((200, {"deviceId": "pc-01", "revision": 1, "mode": "normal", "examId": None}), self.poll())
        exam = self.assign("exam-a")
        self.assertEqual(2, exam["revision"])
        self.assertEqual(exam, self.assign("exam-a"))
        self.assertEqual((200, {"deviceId": "pc-01", **exam}), self.poll())
        self.assertIn("X-ExamLab-Assignment-Boot", self.response_headers)
        self.assertEqual(3, self.assign(None)["revision"])
        self.assertEqual(3, self.assign(None)["revision"])
        self.assertEqual(4, self.assign("exam-a")["revision"])
        self.stop_server()
        self.start_server()
        self.assertEqual(4, self.poll()[1]["revision"])
        self.assertEqual(5, self.assign("exam-b")["revision"])

    def test_legacy_assignment_history_migration(self):
        with closing(connect(self.path)) as db, db:
            db.execute("DROP TABLE assignments")
            db.execute("""CREATE TABLE assignments (
                device_id TEXT NOT NULL REFERENCES devices(device_id),
                revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 2147483647),
                exam_id TEXT, PRIMARY KEY (device_id, revision), UNIQUE (device_id, exam_id))""")
            db.executemany("INSERT INTO assignments VALUES (?, ?, ?)",
                           [("pc-01", 1, None), ("pc-01", 2, "exam-a"), ("pc-01", 3, None)])
        with closing(connect(self.path)) as db:
            migrate_assignment_history(db)
            migrate_assignment_history(db)
            with db:
                self.assertEqual(4, assign(db, "pc-01", "exam-a")["revision"])
            self.assertEqual([(1, None), (2, "exam-a"), (3, None), (4, "exam-a")],
                             [tuple(row) for row in db.execute("SELECT revision, exam_id FROM assignments ORDER BY revision")])

    def test_authentication_and_token_rotation(self):
        with closing(connect(self.path)) as db, db:
            second_token = register(db, "pc-02")
        self.assertEqual(401, self.poll(device_id="pc-02")[0])
        self.assertEqual(401, self.poll(token=second_token)[0])
        self.assertEqual(401, self.send(b"{}", token=None)[0])
        self.assertEqual("never", self.status()["connection"])
        self.assertEqual("never", self.status("pc-02")["connection"])
        exam = self.assign("exam-a")
        with closing(connect(self.path)) as db, db:
            new_token = register(db, "pc-01", rotate=True)
        self.assertEqual(401, self.poll()[0])
        self.assertEqual((200, {"deviceId": "pc-01", **exam}), self.poll(token=new_token))
        self.assertEqual(200, self.poll(device_id="pc-02", token=second_token)[0])

    def test_windows_enrollment_is_proxy_only_and_replays_same_claim(self):
        receipt = {
            "network": {
                "ProxyEndpointIP": "192.0.2.10", "ProxyEndpointPort": 3128, "TechnicalAccess": [],
                "ControllerEndpoint": {"IP": "192.0.2.10", "Port": 21650},
                "WazuhEndpoint": {"IP": "192.0.2.10", "Port": 1514},
            },
            "registration": {"url": "https://192.0.2.10:21650/exam/v1/poll", "deviceId": "pc-01", "token": self.token},
            "wazuhKey": base64.b64encode(b"002 pc-01 any " + b"b" * 64).decode(),
        }
        path = self.path.parent / "registration.json"
        path.touch(mode=0o600)
        path.write_text(json.dumps(receipt), encoding="utf-8")
        slot = EnrollmentSlot(self.path.parent / "windows-enrollment")
        with closing(connect(self.path)) as db:
            validated = enrollment_receipt(path, db)
        slot.path.mkdir(mode=0o700)
        with slot.locked() as directory:
            slot.write(directory, {
                "receipt": validated, "claimDigest": None,
                "expiresUtc": iso_utc(utc_now() + timedelta(minutes=20)),
            })
        claim = json.dumps({"claim": "f" * 64})
        proof = self.enable_teacher_panel()
        self.assertEqual(403, self.send(claim, path=ENROLLMENT_PATH, headers=proof)[0])
        for outside in ('9.255.255.255', '11.0.0.0', '192.168.1.1', '::1', '::ffff:10.1.2.3', '010.1.2.3'):
            self.assertEqual(403, self.send(claim, path=ENROLLMENT_PATH, headers={
                **proof, 'X-ExamLab-Client-Address': outside,
                'X-Forwarded-For': '10.1.2.3', 'X-Real-IP': '10.1.2.3',
            })[0])
        proof['X-ExamLab-Client-Address'] = '10.1.2.3'
        self.assertEqual(404, self.send(claim, path=ENROLLMENT_PATH)[0])
        self.assertEqual((200, receipt), self.send(claim, path=ENROLLMENT_PATH, headers=proof))
        self.assertEqual(200, self.poll()[0])
        self.assertEqual((200, receipt), self.send(claim, path=ENROLLMENT_PATH, headers=proof))
        other = json.dumps({"claim": "e" * 64})
        self.assertEqual(409, self.send(other, path=ENROLLMENT_PATH, headers=proof)[0])
        slot.disarm()
        self.assertEqual(404, self.send(claim, path=ENROLLMENT_PATH, headers=proof)[0])

    def test_windows_enrollment_ten_concurrent_places_and_retries(self):
        receipts = [{"registration": {"deviceId": "pc-01", "token": self.token}}]
        with closing(connect(self.path)) as db:
            for number in range(2, 11):
                device_id = f"pc-{number:02}"
                with db:
                    token = register(db, device_id)
                receipts.append({"registration": {"deviceId": device_id, "token": token}})
        slot = EnrollmentSlot(self.path.parent / "windows-enrollment")
        expires = (utc_now() + timedelta(minutes=20)).astimezone(timezone(timedelta(hours=3)))
        slot.arm(receipts, expires)
        self.assertEqual(iso_utc(expires.astimezone(timezone.utc)), json.loads(slot.state.read_text())["expiresUtc"])
        headers = {**self.enable_teacher_panel(), 'X-ExamLab-Client-Address': '10.255.255.254'}

        def enroll(number):
            claim = json.dumps({"claim": f"{number:064x}"})
            return self.send(claim, path=ENROLLMENT_PATH, headers=headers)

        with ThreadPoolExecutor(max_workers=5) as pool:
            results = list(pool.map(enroll, [0, 0, *range(1, 10)]))
        self.assertEqual(results[0], results[1])
        allocations = [results[0], *results[2:]]
        self.assertEqual([200] * 10, [code for code, _ in allocations])
        self.assertCountEqual([receipt for _, receipt in allocations], receipts)
        self.assertEqual((409, {"error": "enrollment-already-claimed"}), enroll(10))
        self.assertEqual(results[0], enroll(0))

    def test_diagnostics_before_enrollment_and_duplicate_at_capacity(self):
        self.server.db_path = self.path.parent / "unused.sqlite3"
        directory = self.path.parent / "diagnostics"
        self.server.diagnostics_store = DiagnosticStore(directory)
        headers = {"Content-Type": "application/zip"}

        def zip_body(content):
            buffer = BytesIO()
            with ZipFile(buffer, "w") as archive:
                archive.writestr("attempt/child-error.txt", content)
            return buffer.getvalue()

        body = zip_body(b"raw diagnostic bytes\0\xff")
        self.assertEqual(404, self.send(body, path=DIAGNOSTICS_PATH, headers=headers)[0])
        directory.mkdir(mode=0o700)
        self.assertEqual(400, self.send(body[:8], path=DIAGNOSTICS_PATH, headers=headers)[0])
        self.assertEqual(415, self.send(body, path=DIAGNOSTICS_PATH)[0])
        oversized = {**headers, "Content-Length": str(MAX_DIAGNOSTICS_BODY + 1)}
        self.assertEqual(413, self.send(b"", path=DIAGNOSTICS_PATH, headers=oversized)[0])
        with patch("exam_controller.artifacts.uploads.MAX_DIAGNOSTICS_STORAGE", len(body)):
            first = self.send(body, path=DIAGNOSTICS_PATH, headers=headers)
            self.assertEqual(201, first[0])
            self.assertRegex(first[1]["reportId"], r"\A[0-9a-f]{32}\Z")
            self.assertEqual(first, self.send(body, path=DIAGNOSTICS_PATH, headers=headers))
            self.assertEqual(
                (503, {"error": "diagnostics-capacity"}),
                self.send(zip_body(b"different"), path=DIAGNOSTICS_PATH, headers=headers),
            )
        stored = list(directory.iterdir())
        self.assertEqual([f"{first[1]['reportId']}.zip"], [file.name for file in stored])
        self.assertEqual(body, stored[0].read_bytes())
        self.assertEqual(0o600, stored[0].stat().st_mode & 0o777)
        self.assertEqual(404, self.get(DIAGNOSTICS_PATH)[0])
        self.assertFalse(self.server.db_path.exists())

    def test_diagnostic_enrollment_two_clients_loss_replay_and_addressed_revocation(self):
        path = self.path.parent / "empty.sqlite3"
        with closing(connect(path, create=True)) as db, db:
            db.executescript(SCHEMA + DIAGNOSTIC_ENROLLMENT_SCHEMA)
            self.assertEqual(0, db.execute("SELECT count(*) FROM devices").fetchone()[0])
            self.assertEqual(0, db.execute("SELECT count(*) FROM exam_places").fetchone()[0])
        wazuh = Mock(spec=WazuhEnrollment)

        def issue_key(name):
            key = f"{wazuh.get_or_create.call_count:03d} {name} any {name.removeprefix('diag-') * 2}"
            return base64.b64encode(key.encode("ascii")).decode("ascii")

        wazuh.get_or_create.side_effect = issue_key
        network = {
            "ControllerEndpoint": {"IP": "192.0.2.10", "Port": 21650},
            "WazuhEndpoint": {"IP": "192.0.2.10", "Port": 1514},
        }
        url = "https://192.0.2.10:21650/exam/v1/poll"
        self.server.db_path = path
        pilot = DiagnosticEnrollment(path.parent, url, network, wazuh)
        self.server.diagnostic_enrollment = pilot
        headers = {**self.enable_teacher_panel(), 'X-ExamLab-Client-Address': '10.0.0.1'}

        def enroll(number, *, source_ip=None):
            claim = json.dumps({"claim": f"{number:064x}"})
            return self.send(claim, path=ENROLLMENT_PATH, headers=headers, source_ip=source_ip)

        # Ответ потерян после успешной записи. Следующий вызов приходит с другого адреса.
        with patch.object(PollHandler, "reply", return_value=None):
            with self.assertRaises(RemoteDisconnected):
                enroll(1, source_ip="127.0.0.1")
        self.assertEqual(1, wazuh.get_or_create.call_count)
        self.stop_server()
        self.start_server()
        self.server.db_path = path
        pilot = DiagnosticEnrollment(path.parent, url, network, wazuh)
        self.server.diagnostic_enrollment = pilot
        headers = {**self.enable_teacher_panel(), 'X-ExamLab-Client-Address': '10.0.0.1'}
        first = enroll(1, source_ip="127.0.0.2")
        self.assertEqual(200, first[0])
        self.assertEqual(1, wazuh.get_or_create.call_count)
        second = enroll(2, source_ip="127.0.0.1")
        self.assertEqual(200, second[0])
        self.assertNotEqual(first[1]["wazuhKey"], second[1]["wazuhKey"])
        first_registration, second_registration = (receipt[1]["registration"] for receipt in (first, second))
        self.assertNotEqual(first_registration["deviceId"], second_registration["deviceId"])
        self.assertNotEqual(first_registration["token"], second_registration["token"])
        for registration in (first_registration, second_registration):
            device_id, token = registration["deviceId"], registration["token"]
            self.assertEqual((200, {"deviceId": device_id, "revision": 1, "mode": "normal", "examId": None}),
                             self.poll(device_id=device_id, token=token))
        self.assertEqual(first, enroll(1, source_ip="127.0.0.2"))
        with closing(connect(path)) as db, db:
            self.assertEqual(2, db.execute("SELECT count(*) FROM devices").fetchone()[0])
            self.assertEqual(0, db.execute("SELECT count(*) FROM exam_places").fetchone()[0])
        with closing(connect(path)) as db, db:
            assign(db, first_registration["deviceId"], "isolated-exam")
        wazuh.revoke.side_effect = [WazuhEnrollmentError(), None]
        with closing(connect(path)) as db, self.assertRaises(WazuhEnrollmentError):
            pilot.revoke(first_registration["deviceId"], db)
        self.assertEqual((410, {"error": "diagnostic-enrollment-revoked"}), enroll(1))
        self.assertEqual(401, self.poll(device_id=first_registration["deviceId"], token=first_registration["token"])[0])
        self.assertEqual(second, enroll(2))
        with closing(connect(path)) as db, db:
            self.assertEqual("normal", status(db, first_registration["deviceId"], 45)["assignment"]["mode"])
        with closing(connect(path)) as db:
            pilot.revoke(first_registration["deviceId"], db)
        self.assertEqual([(first_registration["deviceId"],)] * 2, [entry.args for entry in wazuh.revoke.call_args_list])

    def test_wazuh_recovers_existing_named_agent_and_revokes_only_its_id(self):
        wazuh = object.__new__(WazuhEnrollment)
        wazuh.authorization = "Basic test"
        name = "diag-" + "a" * 32
        key = base64.b64encode(f"021 {name} any {'b' * 64}".encode()).decode()
        authorize = {"token": "test.token.value"}
        match = {"affected_items": [{"id": "021", "name": name}]}
        with patch.object(wazuh, "request", side_effect=[authorize, {"affected_items": []}, WazuhEnrollmentError(),
                                                         authorize, match, {"affected_items": [{"id": "021", "key": key}]},
                                                         authorize, match, {"affected_items": ["021"]}]) as request:
            with self.assertRaises(WazuhEnrollmentError):
                wazuh.get_or_create(name)
            self.assertEqual(key, wazuh.get_or_create(name))
            wazuh.revoke(name)
            self.assertEqual(("POST", "/agents", "Bearer test.token.value", {"name": name, "ip": "any"}),
                             request.call_args_list[2].args)
            self.assertEqual(("GET", "/agents/021/key", "Bearer test.token.value"), request.call_args_list[5].args)
            self.assertEqual(("DELETE", "/agents?agents_list=021&status=all&older_than=0s&purge=true", "Bearer test.token.value"),
                             request.call_args_list[8].args)

    def test_report_order_override_and_connection_age(self):
        normal = self.assign(None)
        exam = self.assign("exam-a")
        applied = {
            **exam, "outcome": "applied", "reason": None, "fullReady": True,
            "observedUtc": "2026-11-19T14:03:25.123Z",
        }
        self.assertEqual(200, self.poll(applied)[0])
        report = self.status()["latestReport"]
        self.assertEqual(applied["observedUtc"], report["observedUtc"])
        self.assertEqual(report, self.status()["lastApplied"])
        self.assertEqual(200, self.poll(applied)[0])
        self.assertEqual(report, self.status()["latestReport"])
        earlier = {**applied, **normal, "observedUtc": "2026-11-19T14:05:25.123Z"}
        self.assertEqual(200, self.poll(earlier)[0])
        self.assertEqual(report, self.status()["latestReport"])
        self.assertEqual(report, self.status()["lastApplied"])
        overridden = {
            **applied, "outcome": "overridden", "reason": "local-normal", "fullReady": False,
            "observedUtc": "2026-11-19T14:04:25.123Z",
        }
        self.assertEqual(200, self.poll(overridden)[0])
        self.assertEqual(200, self.poll(applied)[0])
        snapshot = self.status()
        self.assertEqual("overridden", snapshot["latestReport"]["outcome"])
        self.assertEqual("applied", snapshot["lastApplied"]["outcome"])
        self.assertEqual("fresh", snapshot["connection"])
        with closing(connect(self.path)) as db, db:
            seen = iso_utc(utc_now() - timedelta(seconds=90))
            db.execute("UPDATE devices SET last_seen = ?", (seen,))
        snapshot = self.status()
        self.assertEqual("stale", snapshot["connection"])
        self.assertGreaterEqual(snapshot["connectionAgeSeconds"], 90)
        self.assertEqual("overridden", snapshot["latestReport"]["outcome"])

    def test_invalid_report_preserves_state(self):
        exam = self.assign("exam-a")
        before = self.status()
        report = {
            **exam, "outcome": "blocked", "reason": "full-not-ready", "fullReady": False,
            "observedUtc": "2026-11-19T14:03:25.123Z",
        }
        for invalid in (
            {"examId": "exam-b"}, {"revision": 3}, {"revision": True},
            {"observedUtc": "2026-02-30T14:03:25.123Z"}, {"fullReady": 0},
            {"fullReady": True}, {"outcome": "applied", "reason": None},
        ):
            with self.subTest(invalid=invalid):
                code, response = self.poll({**report, **invalid})
                self.assertEqual(400, code)
                self.assertEqual({"error"}, response.keys())
        for bad_body in (b"{", b'{"deviceId":"pc-01","result":null,"result":null}',
                         b'{"deviceId":"pc-01","result":{"mode":"normal","mode":"exam"}}'):
            response = self.send(bad_body, self.token)
            self.assertEqual((400, {"error": "invalid-json"}), response)
        self.assertEqual((413, {"error": "body-too-large"}), self.send(b" " * (MAX_BODY + 1), self.token))
        self.assertEqual(404, self.send(b"{}", self.token, path="/register")[0])
        self.assertEqual(before, self.status())
        self.assertEqual(200, self.poll(report)[0])
        self.assertEqual("blocked", self.status()["latestReport"]["outcome"])
        self.assertIsNone(self.status()["lastApplied"])

    def test_readiness_follows_current_assignment_boot_and_guest(self):
        clock = self.clock("2026-11-19T14:00:16.000Z")
        exam = self.assign("exam-a")
        report = {
            **exam, "outcome": "source-applied", "reason": "machine-policies-only", "fullReady": False,
            "observedUtc": "2026-11-19T14:00:05.000Z",
        }
        first = {
            "revision": exam["revision"], "bootUtc": "2026-11-19T14:00:00.000Z",
            "observedUtc": "2026-11-19T14:00:15.000Z", "machineReady": True, "guestSessionId": None,
        }
        self.assertEqual(200, self.poll(report)[0])
        self.assertFalse(self.status()["readiness"]["machineReady"])
        self.assertEqual((200, {"deviceId": "pc-01", **exam}), self.poll(report, readiness=first))
        self.assertTrue(self.status()["readiness"]["machineReady"])
        self.assertFalse(self.status()["readiness"]["guestReady"])
        with self.assertRaises(ValueError):
            self.confirm(first)

        guest_a = {**first, "guestSessionId": "guest-a", "observedUtc": "2026-11-19T14:00:30.000Z"}
        clock.return_value = parse_utc(guest_a["observedUtc"])
        self.assertEqual(200, self.poll(report, readiness=guest_a)[0])
        with self.assertRaises(ValueError):
            self.confirm({**guest_a, "guestSessionId": "guest-b"})
        approval = self.confirm(guest_a)
        self.assertTrue(self.status()["readiness"]["guestReady"])
        self.stop_server()
        self.start_server()
        self.assertTrue(self.status()["readiness"]["guestReady"])
        with closing(connect(self.path)) as db, db:
            table = readiness_table(db)
        for label in ("Можно входить", "Можно начинать", "guest-a", approval["confirmedUtc"]):
            self.assertIn(label, table)

        empty = {**guest_a, "guestSessionId": None, "observedUtc": "2026-11-19T14:00:45.000Z"}
        clock.return_value = parse_utc(empty["observedUtc"])
        self.assertEqual(200, self.poll(report, readiness=empty)[0])
        self.assertEqual(200, self.poll(report, readiness=guest_a)[0])  # Запоздалый пакет.
        self.assertIsNone(self.status()["readiness"]["guestSessionId"])
        same_logon = {**guest_a, "observedUtc": "2026-11-19T14:01:00.000Z"}
        clock.return_value = parse_utc(same_logon["observedUtc"])
        self.assertEqual(200, self.poll(report, readiness=same_logon)[0])
        self.assertFalse(self.status()["readiness"]["guestReady"])
        self.confirm(same_logon)
        guest_b = {**guest_a, "guestSessionId": "guest-b", "observedUtc": "2026-11-19T14:01:15.000Z"}
        clock.return_value = parse_utc(guest_b["observedUtc"])
        self.assertEqual(200, self.poll(report, readiness=guest_b)[0])
        self.assertFalse(self.status()["readiness"]["guestReady"])
        approval = self.confirm(guest_b)

        reboot = {**guest_b, "bootUtc": "2026-11-19T14:02:00.000Z", "observedUtc": "2026-11-19T14:02:15.000Z"}
        clock.return_value = parse_utc(reboot["observedUtc"])
        self.assertEqual(200, self.poll(report, readiness=reboot)[0])
        self.assertFalse(self.status()["readiness"]["machineReady"])
        self.assertFalse(self.status()["readiness"]["guestReady"])
        fresh_report = {**report, "observedUtc": "2026-11-19T14:02:20.000Z"}
        reboot["observedUtc"] = "2026-11-19T14:02:30.000Z"
        clock.return_value = parse_utc(reboot["observedUtc"])
        self.assertEqual(200, self.poll(fresh_report, readiness=reboot)[0])
        self.assertFalse(self.status()["readiness"]["machineReady"])
        self.assertFalse(self.status()["readiness"]["guestReady"])
        self.assertEqual("normal", self.status()["assignment"]["mode"])

        next_exam = self.assign("exam-b")
        self.assertEqual((200, {"deviceId": "pc-01", **next_exam}), self.poll(report, readiness=guest_b))
        status = self.status()["readiness"]
        self.assertFalse(status["machineReady"])
        self.assertFalse(status["guestReady"])
        self.assertIsNone(status["guestSessionId"])
        self.assertEqual(approval, status["lastGuestConfirmation"])

    def test_readiness_expires_even_with_legacy_polls_and_requires_new_approval(self):
        exam = self.assign("exam-a")
        report = {
            **exam, "outcome": "source-applied", "reason": "machine-policies-only", "fullReady": False,
            "observedUtc": "2026-11-19T14:00:05.000Z",
        }
        evidence = {
            "revision": exam["revision"], "bootUtc": "2026-11-19T14:00:00.000Z",
            "observedUtc": "2026-11-19T14:00:15.000Z", "machineReady": True, "guestSessionId": "guest-a",
        }
        now = parse_utc("2026-11-19T14:00:16.000Z")
        with patch("exam_controller.contracts.clock.utc_now", return_value=now) as clock:
            self.assertEqual(200, self.poll(report, readiness=evidence)[0])
            self.confirm(evidence)
            before = self.status()["readiness"]
            self.assertTrue(before["guestReady"])
            clock.return_value = now + timedelta(seconds=45)
            self.assertEqual("stale", self.status()["connection"])
            self.assertEqual(200, self.poll(report)[0])
            self.assertEqual(200, self.poll(report, readiness=evidence)[0])
            stale = self.status()
            self.assertEqual("fresh", stale["connection"])
            self.assertFalse(stale["readiness"]["machineReady"])
            self.assertFalse(stale["readiness"]["guestReady"])
            self.assertEqual(before["lastMachineConfirmation"], stale["readiness"]["lastMachineConfirmation"])
            self.assertEqual(before["lastGuestConfirmation"], stale["readiness"]["lastGuestConfirmation"])
            with self.assertRaises(ValueError):
                self.confirm(evidence)
            self.assertEqual(200, self.poll(report, readiness={**evidence, "observedUtc": iso_utc(clock.return_value)})[0])
            self.assertTrue(self.status()["readiness"]["machineReady"])
            self.assertFalse(self.status()["readiness"]["guestReady"])
            self.confirm(evidence)
            self.assertTrue(self.status()["readiness"]["guestReady"])

    def test_bad_readiness_and_local_normal_cannot_create_positive_status(self):
        self.clock("2026-11-19T14:00:45.000Z")
        exam = self.assign("exam-a")
        report = {
            **exam, "outcome": "source-applied", "reason": "machine-policies-only", "fullReady": False,
            "observedUtc": "2026-11-19T14:00:05.000Z",
        }
        evidence = {
            "revision": exam["revision"], "bootUtc": "2026-11-19T14:00:00.000Z",
            "observedUtc": "2026-11-19T14:00:15.000Z", "machineReady": True, "guestSessionId": "guest-a",
        }
        before = self.status()
        for bad in ({"revision": 3}, {"machineReady": 1}, {"guestSessionId": "имя"}, {"bootUtc": "2026-11-19T14:00:20.000Z"}):
            with self.subTest(bad=bad):
                reply = self.poll(report, readiness={**evidence, **bad})
                self.assertEqual((400, {"error": "invalid-readiness"}), reply)
        self.assertEqual(401, self.poll(report, readiness=evidence, token="x" * 43)[0])
        self.assertEqual(before, self.status())
        self.assertEqual(200, self.poll({**report, "reason": "effective-readback-pending"}, readiness=evidence)[0])
        self.assertFalse(self.status()["readiness"]["machineReady"])
        report["observedUtc"] = "2026-11-19T14:00:20.000Z"
        evidence["observedUtc"] = "2026-11-19T14:00:30.000Z"
        self.assertEqual(200, self.poll(report, readiness=evidence)[0])
        self.confirm(evidence)
        error = {**report, "outcome": "error", "reason": "machine-apply-failed", "observedUtc": "2026-11-19T14:00:31.000Z"}
        self.assertEqual(200, self.poll(error)[0])
        report["observedUtc"] = "2026-11-19T14:00:32.000Z"
        self.assertEqual(200, self.poll(report)[0])
        self.assertFalse(self.status()["readiness"]["machineReady"])
        evidence["observedUtc"] = "2026-11-19T14:00:33.000Z"
        self.assertEqual(200, self.poll(report, readiness=evidence)[0])
        self.assertTrue(self.status()["readiness"]["machineReady"])
        self.assertFalse(self.status()["readiness"]["guestReady"])
        self.confirm(evidence)
        overridden = {
            **report, "outcome": "overridden", "reason": "local-normal", "observedUtc": "2026-11-19T14:00:35.000Z",
        }
        self.assertEqual(200, self.poll(overridden)[0])
        self.assertEqual(200, self.poll(report, readiness={**evidence, "observedUtc": "2026-11-19T14:00:45.000Z"})[0])
        self.assertFalse(self.status()["readiness"]["machineReady"])
        self.assertFalse(self.status()["readiness"]["guestReady"])

    def test_delayed_or_future_observation_does_not_extend_readiness(self):
        clock = self.clock("2026-11-19T14:00:15.000Z")
        exam = self.assign("exam-a")
        report = {
            **exam, "outcome": "source-applied", "reason": "machine-policies-only", "fullReady": False,
            "observedUtc": "2026-11-19T14:00:05.000Z",
        }
        evidence = {
            "revision": exam["revision"], "bootUtc": "2026-11-19T14:00:00.000Z",
            "observedUtc": "2026-11-19T14:00:15.000Z", "machineReady": True, "guestSessionId": "guest-a",
        }
        self.assertEqual(200, self.poll(report, readiness=evidence)[0])
        self.confirm(evidence)
        confirmed = self.status()["readiness"]

        clock.return_value = parse_utc("2026-11-19T14:01:06.000Z")
        for observed in ("2026-11-19T14:00:20.000Z", "2026-11-19T14:01:12.000Z"):
            with self.subTest(observed=observed):
                self.assertEqual(200, self.poll(report, readiness={**evidence, "observedUtc": observed})[0])
                stale = self.status()["readiness"]
                self.assertFalse(stale["machineReady"])
                self.assertFalse(stale["guestReady"])
                self.assertEqual(confirmed["lastObservationUtc"], stale["lastObservationUtc"])
                with self.assertRaises(ValueError):
                    self.confirm(evidence)
        future = {**report, "observedUtc": "2026-11-19T14:02:00.000Z"}
        self.assertEqual(200, self.poll(future, readiness={**evidence, "observedUtc": future["observedUtc"]})[0])
        self.assertEqual(200, self.poll(future)[0])
        self.assertEqual(report["observedUtc"], self.status()["latestReport"]["observedUtc"])

        # Предыдущая версия могла сохранить отчёт с часами, ушедшими вперёд.
        with closing(connect(self.path)) as db, db:
            db.execute("UPDATE devices SET latest_report = ?", (json.dumps(future),))

        borderline = {**evidence, "observedUtc": "2026-11-19T14:00:22.000Z"}
        self.assertEqual(200, self.poll(report, readiness=borderline)[0])
        self.assertTrue(self.status()["readiness"]["machineReady"])
        self.assertFalse(self.status()["readiness"]["guestReady"])
        confirmation = self.confirm(borderline)
        clock.return_value += timedelta(seconds=1)
        stale = self.status()["readiness"]
        self.assertFalse(stale["machineReady"])
        self.assertFalse(stale["guestReady"])
        self.assertEqual(confirmation, stale["lastGuestConfirmation"])

    def test_teacher_panel_shows_status_and_last_confirmation(self):
        proof = self.enable_teacher_panel()
        clock = self.clock("2026-11-19T14:00:15.000Z")
        exam = self.assign("exam-a")
        report = {
            **exam, "outcome": "source-applied", "reason": "machine-policies-only", "fullReady": False,
            "observedUtc": "2026-11-19T14:00:05.000Z",
        }
        evidence = {
            "revision": exam["revision"], "bootUtc": "2026-11-19T14:00:00.000Z",
            "observedUtc": "2026-11-19T14:00:15.000Z", "machineReady": True, "guestSessionId": "opaque-guest-id",
        }
        self.assertEqual(200, self.poll(report, readiness=evidence)[0])
        status_code, headers, panel = self.get(headers={**proof, "Authorization": f"Bearer {self.token}"})
        self.assertEqual(200, status_code)
        self.assertEqual("text/html; charset=utf-8", headers["Content-Type"])
        self.assertEqual("ru", headers["Content-Language"])
        self.assertEqual("no-store", headers["Cache-Control"])
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertIn('<meta http-equiv="refresh" content="5">', panel)
        self.assertIn("Можно входить", panel)
        self.assertIn("Можно начинать", panel)
        self.assertIn("<td>Есть</td><td>Да</td><td>Нет</td>", panel)
        self.assertNotIn(self.token, panel)
        self.assertNotIn(proof[TEACHER_PROXY_HEADER], panel)
        self.assertNotIn(evidence["guestSessionId"], panel)

        confirmation = self.confirm(evidence)
        self.assertIn("<td>Есть</td><td>Да</td><td>Да</td>", self.get(headers=proof)[2])
        clock.return_value += timedelta(seconds=45)
        panel = self.get(headers=proof)[2]
        self.assertIn("<td>Нет связи</td><td>Нет</td><td>Нет</td>", panel)
        self.assertIn(confirmation["confirmedUtc"], panel)
        self.assertEqual(404, self.send(b"{}", self.token, path=TEACHER_PATH)[0])
        self.assertEqual(404, self.get(POLL_PATH)[0])
        self.assertEqual(404, self.get(TEACHER_PATH + "/")[0])

    def test_teacher_panel_escapes_stored_label(self):
        # Старая БД может содержать метку, записанную вне интерфейса контроллера.
        unsafe = '<a href="https://example.invalid">ссылка</a>'
        with closing(connect(self.path)) as db, db:
            db.execute("UPDATE assignments SET exam_id = ?", (unsafe,))
        status_code, _, panel = self.get(headers=self.enable_teacher_panel())
        self.assertEqual(200, status_code)
        self.assertNotIn(unsafe, panel)
        self.assertIn("&lt;a href=&quot;https://example.invalid&quot;&gt;ссылка&lt;/a&gt;", panel)

    def test_teacher_panel_requires_exact_proxy_proof_even_on_loopback(self):
        proof = {TEACHER_PROXY_HEADER: "a" * 64}
        self.assertEqual(404, self.get(headers=proof)[0])
        self.enable_teacher_panel()
        for headers in (None, {TEACHER_PROXY_HEADER: "b" * 64}, {"Authorization": f"Bearer {self.token}"}):
            self.assertEqual(404, self.get(headers=headers)[0])
        query = TEACHER_PATH + "?token=" + proof[TEACHER_PROXY_HEADER]
        status_code, _, response = self.get(query, headers=proof)
        self.assertEqual(404, status_code)
        self.assertEqual({"error": "not-found"}, json.loads(response))
        with closing(HTTPConnection(*self.server.server_address, timeout=2)) as client:
            client.putrequest("GET", TEACHER_PATH)
            client.putheader(TEACHER_PROXY_HEADER, proof[TEACHER_PROXY_HEADER])
            client.putheader(TEACHER_PROXY_HEADER, proof[TEACHER_PROXY_HEADER])
            client.endheaders()
            self.assertEqual(404, client.getresponse().status)
        self.assertEqual(200, self.get(headers=proof)[0])
        self.assertEqual(200, self.poll()[0])

    def test_teacher_proxy_token_requires_private_file_and_exact_format(self):
        path = self.path.parent / "teacher-proxy-token"
        token = "a" * 64
        path.write_text(token + "\n", encoding="ascii")
        path.chmod(0o600)
        self.assertEqual(token, read_teacher_proxy_token(path))
        path.chmod(0o640)
        with self.assertRaises(ValueError):
            read_teacher_proxy_token(path)
        path.chmod(0o600)
        path.write_text(token + "\n\n", encoding="ascii")
        with self.assertRaises(ValueError):
            read_teacher_proxy_token(path)


if __name__ == "__main__":
    unittest.main()
