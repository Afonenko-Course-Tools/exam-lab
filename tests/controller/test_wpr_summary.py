from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection
import json
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from exam_controller.artifacts.uploads import WprSummaryStore
from exam_controller.contracts.constants import POLL_PATH, WPR_SUMMARY_PATH
from exam_controller.devices.registry import assign, register
from exam_controller.persistence.database import connect
from exam_controller.persistence.schema import SCHEMA
from exam_controller.transport.http import ControllerHTTPServer, PollHandler


class WprSummaryTest(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.db_path = Path(scratch.name) / "controller.sqlite3"
        self.store_path = self.db_path.parent / "wpr-summaries"
        with closing(connect(self.db_path, create=True)) as db, db:
            db.executescript(SCHEMA)
            with db:
                self.token = register(db, "pc-01")
            with db:
                self.other_token = register(db, "pc-02")
            with db:
                self.revision = assign(db, "pc-01", "regular-exam")["revision"]
                db.execute(
                    "INSERT INTO assignment_boots VALUES (?, ?, ?)",
                    ("pc-01", self.revision, "2026-12-11T09:00:00.000Z"),
                )
            with db:
                assign(db, "pc-02", "other-exam")
            with db:
                self.normal_revision = assign(db, "pc-01", None)["revision"]

        self.server = ControllerHTTPServer(("127.0.0.1", 0), PollHandler)
        self.server.db_path = self.db_path
        self.server.wpr_summary_store = WprSummaryStore(self.store_path)
        self.thread = Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02})
        self.thread.start()
        self.addCleanup(self.stop_server)

    def stop_server(self):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()

    def report(self, **overrides):
        return {
            "schemaVersion": 1,
            "deviceId": "pc-01",
            "examId": "regular-exam",
            "revision": self.revision,
            "runId": "1234567890abcdef" * 2,
            "bootUtc": "2026-12-12T09:00:00.000Z",
            "startedUtc": "2026-12-12T09:02:00.1234567+00:00",
            "status": "closed",
            "stopReason": "completed",
            "seconds": 51,
            "etlBytes": 1234567,
            "etlSha256": "abcdef01" * 8,
            "eventsLost": 0,
            "eventsDropped": None,
            **overrides,
        }

    def request(self, method, path, body=None, **overrides):
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            **overrides,
        }
        with closing(HTTPConnection(*self.server.server_address, timeout=3)) as client:
            client.request(method, path, body, headers)
            response = client.getresponse()
            self.assertEqual("no-store", response.getheader("Cache-Control"))
            return response.status, json.loads(response.read())

    def upload(self, body=None, **headers):
        if body is None:
            body = json.dumps(self.report()).encode()
        return self.request("POST", WPR_SUMMARY_PATH, body, **headers)

    def poll(self):
        return self.request("POST", POLL_PATH, b'{"deviceId":"pc-01","result":null}')

    def test_explicit_private_directory_and_no_download_route(self):
        self.assertEqual(404, self.upload()[0])
        target = self.store_path.with_name("substitute")
        target.mkdir(mode=0o700)
        self.store_path.symlink_to(target, target_is_directory=True)
        self.assertEqual(404, self.upload()[0])
        self.assertEqual([], list(target.iterdir()))
        self.store_path.unlink()
        self.store_path.mkdir()
        self.store_path.chmod(0o755)
        self.assertEqual(404, self.upload()[0])

        self.store_path.chmod(0o700)
        status, receipt = self.upload()
        self.assertEqual(201, status)
        self.assertEqual(404, self.request("GET", WPR_SUMMARY_PATH)[0])
        self.assertEqual(404, self.request("GET", f"{WPR_SUMMARY_PATH}/{receipt['reportId']}")[0])
        self.assertEqual(200, self.poll()[0])

    def test_exact_historical_assignment_works_after_normal_and_boot_change(self):
        self.store_path.mkdir(mode=0o700)
        self.assertEqual(401, self.upload(Authorization="invalid")[0])
        self.assertEqual(401, self.upload(Authorization=f"Bearer {self.other_token}")[0])
        for overrides in (
            {"examId": "other-exam"},
            {"revision": self.normal_revision},
            {"revision": self.normal_revision + 1},
            {"deviceId": "pc-02"},
        ):
            with self.subTest(**overrides):
                token = self.other_token if overrides.get("deviceId") else self.token
                self.assertEqual(
                    (403, {"error": "wpr-summary-assignment-required"}),
                    self.upload(json.dumps(self.report(**overrides)).encode(), Authorization=f"Bearer {token}"),
                )
        self.assertEqual([], list(self.store_path.iterdir()))
        self.assertEqual(201, self.upload()[0])
        self.assertEqual(self.normal_revision, self.poll()[1]["revision"])

    def test_atomic_idempotent_storage_concurrent_receipt_and_conflict(self):
        self.store_path.mkdir(mode=0o700)
        body = json.dumps(self.report(), indent=2).encode()
        with ThreadPoolExecutor(max_workers=2) as writers:
            requests = [writers.submit(self.upload, body) for _ in range(2)]
            first, second = sorted(request.result() for request in requests)
        self.assertEqual((200, 201), (first[0], second[0]))
        receipt = first[1]
        self.assertEqual(receipt, second[1])
        self.assertEqual({"reportId", "sha256"}, set(receipt))
        self.assertRegex(receipt["reportId"], r"^[0-9a-f]{32}$")
        self.assertEqual(sha256(body).hexdigest(), receipt["sha256"])
        saved = self.store_path / f"{receipt['reportId']}.json"
        self.assertEqual(body, saved.read_bytes())
        self.assertEqual(0o600, stat.S_IMODE(saved.stat().st_mode))
        self.assertEqual((200, receipt), self.upload(body))
        self.assertEqual((409, {"error": "wpr-summary-conflict"}), self.upload(body + b" "))
        self.assertEqual([saved], list(self.store_path.iterdir()))
        self.assertEqual(body, saved.read_bytes())

        fresh = json.dumps(self.report(runId="0" * 32)).encode()
        status, next_receipt = self.upload(fresh)
        self.assertEqual(201, status)
        self.assertNotEqual(receipt["reportId"], next_receipt["reportId"])

    def test_conflict_never_follows_existing_symlink(self):
        self.store_path.mkdir(mode=0o700)
        body = json.dumps(self.report()).encode()
        _, receipt = self.upload(body)
        final = self.store_path / f"{receipt['reportId']}.json"
        final.unlink()
        target = self.store_path.with_name("outside.json")
        target.write_bytes(body)
        final.symlink_to(target)
        self.assertEqual(409, self.upload(body)[0])
        self.assertEqual(body, target.read_bytes())
        self.assertTrue(final.is_symlink())

    def test_strict_schema_and_size(self):
        self.store_path.mkdir(mode=0o700)
        for overrides in (
            {"schemaVersion": True},
            {"schemaVersion": 2},
            {"deviceId": "../pc-01"},
            {"examId": []},
            {"revision": False},
            {"revision": 0},
            {"revision": 1 << 31},
            {"runId": "A" * 32},
            {"bootUtc": "2026-02-30T09:00:00Z"},
            {"bootUtc": "2026-12-12T09:00:00+03:00"},
            {"bootUtc": None},
            {"startedUtc": None},
            {"status": []},
            {"stopReason": "C:\\private"},
            {"stopReason": []},
            {"seconds": 86401},
            {"seconds": 1.0},
            {"seconds": None},
            {"etlBytes": 0},
            {"etlBytes": 1 << 63},
            {"etlBytes": None},
            {"etlSha256": "A" * 64},
            {"etlSha256": None},
            {"eventsLost": -1},
            {"eventsLost": 1 << 63},
            {"eventsDropped": True},
            {"eventsDropped": 1 << 63},
            {"filePath": "C:\\private"},
        ):
            with self.subTest(**overrides):
                self.assertEqual(400, self.upload(json.dumps(self.report(**overrides)).encode())[0])
        missing = self.report()
        del missing["eventsDropped"]
        self.assertEqual(400, self.upload(json.dumps(missing).encode())[0])
        body = json.dumps(self.report()).encode()
        self.assertEqual(400, self.upload(b'{"schemaVersion":1,' + body[1:])[0])
        self.assertEqual(400, self.upload(body, **{"Transfer-Encoding": "chunked"})[0])
        self.assertEqual(415, self.upload(body, **{"Content-Type": "application/zip"})[0])
        self.assertEqual(413, self.upload(body.ljust(4097))[0])
        self.assertEqual([], list(self.store_path.iterdir()))
        self.assertEqual(201, self.upload(body.ljust(4096))[0])

    def test_error_report_with_unknown_values(self):
        self.store_path.mkdir(mode=0o700)
        report = self.report(
            status="error", stopReason="context-unavailable", startedUtc=None,
            seconds=None, etlBytes=None, etlSha256=None, eventsLost=None,
        )
        self.assertEqual(201, self.upload(json.dumps(report).encode())[0])

    def test_capacity_refusal_leaves_report_available_for_retry(self):
        self.store_path.mkdir(mode=0o700)
        low_disk = SimpleNamespace(f_bavail=1, f_frsize=4096)
        with patch("exam_controller.artifacts.uploads.os.fstatvfs", return_value=low_disk):
            self.assertEqual((507, {"error": "wpr-summary-capacity"}), self.upload())
        self.assertEqual([], list(self.store_path.iterdir()))
        self.assertEqual(201, self.upload()[0])

    def test_stalled_upload_times_out_while_poll_continues(self):
        self.store_path.mkdir(mode=0o700)
        body = json.dumps(self.report()).encode()
        with patch("exam_controller.transport.http.WPR_SUMMARY_BODY_SECONDS", 0.25):
            with closing(HTTPConnection(*self.server.server_address, timeout=3)) as client:
                client.putrequest("POST", WPR_SUMMARY_PATH)
                client.putheader("Authorization", f"Bearer {self.token}")
                client.putheader("Content-Type", "application/json")
                client.putheader("Content-Length", str(len(body)))
                client.endheaders(body[:1])
                self.assertEqual(200, self.poll()[0])
                response = client.getresponse()
                self.assertEqual(408, response.status)
                self.assertEqual({"error": "wpr-summary-timeout"}, json.loads(response.read()))
        self.assertEqual([], list(self.store_path.iterdir()))


if __name__ == "__main__":
    unittest.main()
