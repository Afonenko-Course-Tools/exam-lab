from datetime import timedelta
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from exam_controller.application import route_check
from exam_controller.contracts.validation import parse_utc, iso_utc
from exam_controller.exams.route import route_decision


class RouteProbeTest(TestCase):
    def test_strict_tls_probes_and_timeout_sources(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            export = directory / "access"
            nginx = directory / "nginx"
            nginx.write_text("location = /__verified_handoff { proxy_read_timeout 100s; }")
            (directory / "binding.py").write_text("TIMEOUT=2.0\nACK_TIMEOUT=90.0\n")
            (directory / "store.py").write_text("ADMISSION_TTL=120")
            urls = {key: "https://moodle.invalid/" + key for key in ("login", "activity", "jwks")}
            urls.update(root="https://moodle.invalid/")
            target = {"activity": urls["activity"], "assessment": "1", "courseInstance": "ci"}
            config = dict(examId="strict-selected", urls=urls, target=target, revision="v1",
                          proxyHost="proxy.invalid", proxyPort=3128, squidCA="a", gatewayCA="b")
            now = parse_utc("2026-12-23T12:00:00.000Z")
            window = {"from": iso_utc(now), "until": iso_utc(now + timedelta(minutes=210))}
            raw = dict(examId="strict-selected", observedUtc=iso_utc(now), revision="v1", target=target,
                       publication=window, enrollment=window, organizationAllowed=True, completeRoster=True,
                       assessment={**window, "accessAllowed": True, "attemptsLeft": 1, "canResume": False},
                       participants={})
            export.write_text(json.dumps(raw))
            responses = [(200, b""), (303, b""), (403, b""), (200, b"jwks")]

            def run():
                with (patch.object(route_check.clock, "utc_now", return_value=now),
                      patch.object(route_check, "get", side_effect=responses) as get,
                      patch.object(route_check, "key_count", return_value=1),
                      patch.object(route_check.http.client, "HTTPConnection") as bridge):
                    bridge.return_value.getresponse.return_value.status = 401
                    result = route_check.check(directory, config, export, directory, nginx)
                    bridge.assert_called_once_with("pl", 3001, timeout=3)
                    bridge.return_value.request.assert_called_once_with("GET", "/")
                    self.assertEqual([3, 3, 3, 2], [len(call.args) for call in get.call_args_list])
                    return result

            self.assertTrue(run()["ready"])
            self.assertFalse(route_decision(directory, "strict-selected", now + timedelta(seconds=45))["ready"])
            config["revision"] = "v2"
            self.assertFalse(run()["ready"])
            config["revision"] = "v1"
            responses[0] = (503, b"")
            self.assertFalse(run()["ready"])
            responses[0] = (200, b"")
            self.assertTrue(run()["ready"])
            nginx.write_text("# proxy_read_timeout 100s;")
            with self.assertRaises(ValueError):
                run()
            self.assertFalse(route_decision(directory, "strict-selected", now)["ready"])

    def test_pilot_common_window_even_on_resume(self):
        from exam_controller.application import pilot_route
        from exam_controller.exams.route import evaluate_route
        now = parse_utc("2026-12-23T16:00:00.000Z")
        end = now + timedelta(minutes=200)
        start = iso_utc(now - timedelta(minutes=10))
        until = iso_utc(end)
        policy = dict(short_name="physical-50513", tid="finish-proof", revision=pilot_route.REVISION,
                      start_at=start, released=start, end_at=until, enroll_end=until, due=until)
        people = [dict(uid="open", joined=True, attempts=1, resume=True),
                  dict(uid="closed", joined=True, attempts=1, resume=False)]
        raw = dict(policy=policy, observed=iso_utc(now), people=people)
        data = pilot_route.export(raw)
        data.update(squid=dict(login=200, activity=303, root=403, tls=True), bridgeReady=True,
                    gateway=dict(ack=90, request=2, lifetime=120, nginx=100, jwks=200, keys=1, tls=True))

        def allowed(uid):
            return evaluate_route(data, pilot_route.SCOPE, now, end, uid)[0]

        self.assertTrue(allowed("open"))
        self.assertTrue(allowed("new"))
        self.assertFalse(allowed("closed"))
        data["assessment"]["from"] = iso_utc(now + timedelta(seconds=1))
        self.assertFalse(allowed("open"))
        data["assessment"]["from"] = start
        data["assessment"]["until"] = iso_utc(end - timedelta(seconds=1))
        self.assertFalse(allowed("open"))
        people.append(people[0])
        with self.assertRaises(ValueError):
            pilot_route.export(raw)
