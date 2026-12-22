"""Проверки готовой группы и отмены назначений прошлой загрузки."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from exam_controller.contracts.validation import parse_utc, iso_utc
from exam_controller.devices.polling import poll
from exam_controller.devices.registry import register, assignment_boot, assign
from exam_controller.exams.assignments import group_assign
from exam_controller.persistence.database import connect
from exam_controller.persistence.schema import SCHEMA

class BootAssignmentsTest(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'test.db'
        self.db = connect(self.path, create=True)
        self.addCleanup(self.db.close)
        self.db.executescript(SCHEMA)
        self.token = register(self.db, 'pc-01')
        self.db.execute('INSERT INTO exam_windows (exam_id, started_utc, ends_utc, ended_utc) VALUES (?, ?, ?, NULL)', ('exam-a','2026-12-09T12:00:00.000Z','2026-12-09T15:20:00.000Z'))
        self.db.commit()
        self.now = parse_utc('2026-12-09T12:00:15.000Z')
        self.boot = '2026-12-09T12:00:00.000Z'
        patch('exam_controller.contracts.clock.utc_now', return_value=self.now).start()
        self.addCleanup(patch.stopall)

    def report(self, revision=1, mode='normal', boot=None, guest='absent', version='test', cleanup=False, signed_out=True, install_completed=None,
               *, source_reason=None, report_observed=None, device='pc-01', observation=None, compatibility=None):
        result = dict(revision=revision, mode=mode, examId=None if mode=='normal' else 'exam-a',
                      outcome='overridden' if cleanup else 'source-applied' if source_reason else 'applied',
                      reason='local-normal-source-confirmed' if cleanup else source_reason, fullReady=False,
                      observedUtc=report_observed or iso_utc(self.now))
        readiness = dict(revision=revision, bootUtc=boot or self.boot, observedUtc=observation or iso_utc(self.now),
                         machineReady=False, guestSessionId=None if guest=='absent' else 'guest-a')
        client = dict(installation=dict(version=version, completedUtc=install_completed or self.boot), guestState=guest, alert=None,
                      support=dict(computerName='PC-01', autoLogon='disabled', console='guest-'+guest))
        if signed_out is not None:
            client['support']['usersSignedOut'] = signed_out
        with self.db:
            return poll(self.db, device, self.token, result, readiness, client, compatibility=compatibility)

    def group(self, selection='*'):
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            return group_assign(self.db, 'exam-a', 'exam', selection, {}, self.now, automatic_lti=True, version='test')

    def selected(self, action, scope='strict-selected', *, issuer=True, version='test', compatibility=None, **fields):
        from exam_controller.application.teacher import teacher_dispatch
        request = dict(action=action, examId=scope, version=version, **fields)
        return teacher_dispatch(self.path, 1, version, 1, request, selected_lti=issuer, compatibility=compatibility)

    def test_usb_pending_clock_behind_rejected_until_fresh_signed_out_observation(self):
        from datetime import timedelta

        self.boot = '2026-12-22T17:00:00.000Z'
        self.now = parse_utc('2026-12-22T17:18:25.554Z')
        report = dict(source_reason='normal-sources-confirmed-usb-pending',
                      report_observed='2026-12-22T17:10:26.954Z')
        with patch('exam_controller.contracts.clock.utc_now', return_value=self.now):
            self.report(**report, observation='2026-12-22T17:16:31.917Z')
            row = self.selected('list')['places'][0]
            self.assertEqual('fresh', row['connection'])
            self.assertEqual('installed', row['installation']['status'])
            decision = row['examAdmission']
            self.assertFalse(decision['ready'])
            self.assertEqual('clock-behind', decision['code'])
            self.assertIn('отстаёт на 114 с', decision['reason'])
            self.assertIn('часы Windows', decision['action'])
            failure = self.selected('exam', devices=['pc-01'])['results'][0]
            self.assertEqual('blocked', failure['status'])
            self.assertEqual(decision, failure['examAdmission'])
            self.assertIn(decision['reason'], failure['reason'])
        self.now += timedelta(seconds=12)
        with patch('exam_controller.contracts.clock.utc_now', return_value=self.now):
            self.assertEqual(decision, self.selected('details', deviceId='pc-01')['examAdmission'])
            self.report(**report, signed_out=False)
            self.assertEqual('sessions-open', self.selected('list')['places'][0]['examAdmission']['code'])
            self.report(**report)
            self.assertTrue(self.selected('list')['places'][0]['examAdmission']['ready'])
            self.assertEqual('pending', self.selected('exam', devices=['pc-01'])['results'][0]['status'])
            self.assertEqual('assigned', self.selected('list')['places'][0]['examAdmission']['code'])

    def test_small_positive_skew_binds_real_boot_and_still_closes_on_reboot(self):
        from datetime import timedelta

        early = iso_utc(self.now + timedelta(milliseconds=300))
        self.report(observation=early, report_observed=early,
                    source_reason='normal-sources-confirmed-usb-pending')
        self.assertEqual('ready', self.selected('list')['places'][0]['examAdmission']['code'])
        self.assertEqual('pending', self.group(['pc-01'])[0]['status'])
        self.assertEqual(self.boot, assignment_boot(self.db, 'pc-01', 2))
        new_boot = '2026-12-09T12:00:10.000Z'
        for boot, ahead in ((early, 301), (new_boot, 5001)):
            response = self.report(boot=boot, observation=iso_utc(self.now + timedelta(milliseconds=ahead)))
            self.assertEqual('exam', response['mode'])
            self.assertEqual(self.boot, self.db.execute('SELECT boot_utc FROM device_boots').fetchone()[0])
        response = self.report(boot=new_boot, observation=iso_utc(self.now + timedelta(seconds=5)))
        self.assertEqual('normal', response['mode'])
        self.assertEqual(new_boot, self.db.execute('SELECT boot_utc FROM device_boots').fetchone()[0])
        self.assertEqual(self.boot, assignment_boot(self.db, 'pc-01', 2))

    def test_future_boot_does_not_count_and_boot_order_survives_backwards_correction(self):
        future = '2026-12-09T12:00:15.100Z'
        self.report(boot=future, observation=future, report_observed=future)
        self.assertIsNone(self.db.execute('SELECT * FROM device_boots').fetchone())
        self.assertIsNone(self.db.execute('SELECT * FROM device_readiness').fetchone())
        self.assertEqual('clock-ahead', self.selected('list')['places'][0]['examAdmission']['code'])
        self.assertEqual([], self.group())
        self.report()
        self.report(boot='2026-12-09T11:58:00.000Z')
        decision = self.selected('list')['places'][0]['examAdmission']
        self.assertEqual('boot-earlier', decision['code'])
        self.assertIn('перезагрузите', decision['action'])
        self.assertEqual([], self.group())
        self.assertEqual(self.boot, self.db.execute('SELECT boot_utc FROM device_boots').fetchone()[0])

    def test_pending_label_only_until_first_answer_without_extending_freshness(self):
        from datetime import timedelta
        from exam_controller.devices.readiness import readiness_snapshots
        from exam_controller.presentation.readiness import readiness_html

        self.report(source_reason='normal-sources-confirmed-usb-pending')
        self.assertFalse(self.selected('list')['places'][0]['preparationPending'])
        scope = self.selected('exam', devices=['pc-01'])['selectedId']
        assigned = self.report(source_reason='normal-sources-confirmed-usb-pending')
        self.assertEqual(scope, assigned['examId'])
        for age in (0, 44, 45, 58, 119, 120):
            now = self.now + timedelta(seconds=age)
            with self.subTest(age=age), patch('exam_controller.contracts.clock.utc_now', return_value=now):
                row = self.selected('list')['places'][0]
                self.assertIs(row['preparationPending'], age < 120)
                self.assertEqual(age, row['connectionAgeSeconds'])
                self.assertEqual('fresh' if age < 45 else 'stale', row['connection'])
                self.assertEqual('pending' if age < 45 else 'offline', row['reportStatus'])
                self.assertFalse(row['machineReady'] or row['guestReady'])
                details = self.selected('details', scope, deviceId='pc-01')
                self.assertIs(details['preparationPending'], age < 120)
                with self.db:
                    page = readiness_html(readiness_snapshots(self.db, now), now)
                label = 'Ждём ответ ПК' if age < 120 else 'Нет связи'
                self.assertIn(f'<td>{label}</td><td>Нет</td><td>Нет</td>', page)

    def test_pending_label_never_masks_a_result_or_reappears_after_it_expires(self):
        from datetime import timedelta

        self.report()
        self.group()
        self.assertTrue(self.selected('list', 'exam-a')['places'][0]['preparationPending'])
        self.assertFalse(self.selected('list', 'exam-b')['places'][0]['preparationPending'])
        self.report(revision=2, mode='exam', source_reason='machine-policies-only')
        for age in (0, 58):
            with patch('exam_controller.contracts.clock.utc_now', return_value=self.now + timedelta(seconds=age)):
                self.assertFalse(self.selected('list', 'exam-a')['places'][0]['preparationPending'])

    def test_pending_label_needs_a_matching_boot_and_no_alert_or_refusal(self):
        self.report()
        self.group()
        with self.db:
            self.db.execute('INSERT INTO device_alerts (device_id, alert_id, report) VALUES (?, ?, ?)',
                            ('pc-01', 'test-alert', '{"revision":2,"phase":"received","reason":"control-signal"}'))
        def pending():
            return self.selected('list', 'exam-a')['places'][0]['preparationPending']
        self.assertFalse(pending())
        with self.db:
            self.db.execute('DELETE FROM device_alerts')
            self.db.execute("UPDATE assignment_boots SET boot_utc = '2026-12-09T12:00:01.000Z'")
        self.assertFalse(pending())
        with self.db:
            self.db.execute('UPDATE assignment_boots SET boot_utc = ?', (self.boot,))
        self.assertTrue(pending())
        for outcome in ('blocked', 'error'):
            report = dict(revision=2, mode='exam', examId='exam-a', outcome=outcome,
                          reason='machine-preflight-failed', fullReady=False, observedUtc=iso_utc(self.now))
            with self.db:
                poll(self.db, 'pc-01', self.token, report)
            self.assertFalse(pending())

    def test_future_observation_cannot_rely_on_last_good_boot(self):
        from datetime import timedelta

        self.report()
        self.report(observation=iso_utc(self.now + timedelta(seconds=70)))
        decision = self.selected('list')['places'][0]['examAdmission']
        self.assertEqual('clock-ahead', decision['code'])
        self.assertIn('спешит на 70 с', decision['reason'])
        self.assertEqual([], self.group())
        self.assertEqual('blocked', self.group(['pc-01'])[0]['status'])
        self.assertEqual('blocked', self.selected('exam', devices=['pc-01'])['results'][0]['status'])

    def test_admission_freshness_boundary_and_selected_scope_gates(self):
        from datetime import timedelta

        observed = iso_utc(self.now + timedelta(seconds=5))
        self.report(observation=observed, report_observed=observed)
        self.assertEqual('lti-disabled', self.selected('list', issuer=False)['places'][0]['examAdmission']['code'])
        self.assertEqual('ready', self.selected('list')['places'][0]['examAdmission']['code'])
        self.now += timedelta(seconds=45)
        with patch('exam_controller.contracts.clock.utc_now', return_value=self.now):
            self.assertEqual('boot-stale', self.selected('list')['places'][0]['examAdmission']['code'])
            self.assertEqual('blocked', self.selected('exam', devices=['pc-01'])['results'][0]['status'])
            self.start_auto()
            self.assertEqual('automatic-window', self.selected('list')['places'][0]['examAdmission']['code'])

    def test_installation_compatibility_is_exact_and_bound_to_one_controller_release(self):
        from exam_controller.application.cli import compatible_installation

        current, previous, other = 'a' * 40, 'b' * 40, 'c' * 40
        pair = current + ':' + previous
        compatibility = compatible_installation(pair, current)
        self.assertIsNone(compatible_installation(pair, other))
        for value in ('*', previous, current + ':*', '*:' + previous, pair + ':' + other, pair[:-1]):
            with self.assertRaises(ValueError):
                compatible_installation(value, current)
        self.report(version=previous)
        for version, accepted in ((current, None), (other, compatibility)):
            self.assertEqual('other-release', self.selected(
                'list', version=version, compatibility=accepted,
            )['places'][0]['examAdmission']['code'])
        args = dict(version=current, compatibility=compatibility)
        self.report(version=other)
        self.assertEqual('other-release', self.selected('list', **args)['places'][0]['examAdmission']['code'])
        self.report(version=previous)
        row = self.selected('list', **args)['places'][0]
        self.assertEqual(previous, row['installation']['version'])
        self.assertEqual('installed', row['installation']['status'])
        self.assertEqual('ready', row['examAdmission']['code'])
        self.assertEqual('pending', self.selected('exam', devices=['pc-01'], **args)['results'][0]['status'])

    def test_compatible_automatic_poll_is_bound_to_window_release(self):
        current, previous, other = 'a' * 40, 'b' * 40, 'c' * 40
        with self.db:
            self.db.execute('UPDATE exam_windows SET auto_version = ?', (current,))
        self.assertEqual('normal', self.report(version=previous, compatibility=(other, previous))['mode'])
        self.assertEqual('normal', self.report(version=previous, signed_out=False,
                                                compatibility=(current, previous))['mode'])
        self.assertEqual('exam', self.report(version=previous, compatibility=(current, previous))['mode'])

    def test_selected_only_resumes_closes_and_preserves_history(self):
        from exam_controller.devices.registry import current_assignment
        from exam_controller.exams.assignments import selected_window

        self.report()
        token = register(self.db, 'pc-02')
        self.db.commit()
        start = self.selected('exam', devices=['pc-01', 'unknown'])
        scope = start['selectedId']
        self.assertRegex(scope, r'^strict-selected-[0-9a-f]{32}$')
        self.assertTrue(selected_window(self.db, scope))
        self.assertEqual(['pending', 'blocked'], [row['status'] for row in start['results']])
        self.assertEqual(scope, self.selected('list')['selectedId'])
        self.assertEqual(12000, self.selected('list')['examWindow']['remainingSeconds'])
        self.assertEqual('unchanged', self.selected('exam', scope, devices=['pc-01'])[0]['status'])
        self.assertEqual('blocked', self.selected('normal', scope, devices=['pc-01'])[0]['status'])
        with self.assertRaises(ValueError):
            self.selected('exam', devices=['pc-02'])
        with self.assertRaises(ValueError):
            self.selected('bind', scope, deviceId='pc-01', student='Студент')
        with self.assertRaises(ValueError):
            self.selected('start-exam', scope)
        with self.assertRaises(ValueError):
            self.selected('exam', scope, devices='*')
        self.token = token
        self.assertEqual('normal', self.report(device='pc-02')['mode'])
        self.assertEqual('normal', current_assignment(self.db, 'pc-02')['mode'])
        self.selected('end-exam', scope)
        self.assertEqual(scope, self.selected('list')['selectedId'])
        self.assertEqual('blocked', self.selected('exam', scope, devices=['pc-02'])[0]['status'])
        with self.db:
            assign(self.db, 'pc-01', None)
        self.assertEqual('strict-selected', self.selected('list')['selectedId'])
        new_scope = self.selected('exam', devices=['pc-02'])['selectedId']
        self.assertNotEqual(scope, new_scope)
        self.assertTrue(selected_window(self.db, scope))
        with self.assertRaises(ValueError):
            self.selected('end-exam', scope)

    def test_selected_refusal_has_no_window(self):
        with self.assertRaises(ValueError):
            self.selected('exam', issuer=False, devices=['pc-01'])
        self.assertEqual('blocked', self.selected('exam', devices=['pc-01'])['results'][0]['status'])
        self.assertEqual(0, self.db.execute('SELECT count(*) FROM selected_exam_windows').fetchone()[0])
        self.start_auto()
        with self.assertRaises(ValueError):
            self.selected('exam', devices=['pc-01'])

    def test_group_requires_current_ready_normal(self):
        self.assertEqual([], self.group())
        self.report(guest='present')
        self.assertEqual([], self.group())
        self.report(version='other')
        self.assertEqual([], self.group())
        self.report()
        self.assertEqual([dict(deviceId='pc-01', status='pending')], self.group())
        self.assertEqual(self.boot, assignment_boot(self.db, 'pc-01', 2))
        self.assertEqual([], self.group())

    def test_unprepared_explicit_automatic_assignment_is_blocked(self):
        self.assertEqual('blocked', self.group(['pc-01'])[0]['status'])

    def test_auto_admits_source_normal_with_fresh_support_in_same_boot(self):
        from datetime import timedelta

        self.start_auto()
        self.now += timedelta(minutes=5)
        with patch('exam_controller.contracts.clock.utc_now', return_value=self.now):
            for reason in ('autologon-restore-pending', 'effective-readback-pending'):
                self.assertEqual('normal', self.report(source_reason=reason)['mode'])
        self.now += timedelta(seconds=1)
        with patch('exam_controller.contracts.clock.utc_now', return_value=self.now):
            self.assertEqual('normal', self.report(
                source_reason='normal-sources-confirmed-usb-pending', signed_out=False,
            )['mode'])
            response = self.report(source_reason='normal-sources-confirmed-usb-pending')
        self.assertEqual('exam', response['mode'])
        self.assertEqual(self.boot, assignment_boot(self.db, 'pc-01', 2))

    def test_source_normal_transition_does_not_expire_with_fresh_support(self):
        from datetime import timedelta

        observed = iso_utc(self.now)
        self.start_auto()
        self.now += timedelta(minutes=5)
        with patch('exam_controller.contracts.clock.utc_now', return_value=self.now):
            response = self.report(
                source_reason='normal-sources-confirmed-usb-pending', report_observed=observed,
            )
        self.assertEqual('exam', response['mode'])

    def test_source_normal_from_previous_boot_cannot_admit_same_revision(self):
        new_boot = '2026-12-09T12:00:10.000Z'
        self.report(
            boot=new_boot, report_observed='2026-12-09T12:00:05.000Z',
            source_reason='normal-sources-confirmed-usb-pending',
        )
        self.assertEqual('blocked', self.group(['pc-01'])[0]['status'])
        self.report(boot=new_boot, source_reason='normal-sources-confirmed-usb-pending')
        self.assertEqual('pending', self.group(['pc-01'])[0]['status'])
        self.assertEqual(new_boot, assignment_boot(self.db, 'pc-01', 2))

    def test_source_normal_ignores_delayed_signed_out_support_from_previous_boot(self):
        new_boot = '2026-12-09T12:00:10.000Z'
        self.report(boot=new_boot, source_reason='normal-sources-confirmed-usb-pending', signed_out=False)
        self.report(boot=self.boot, source_reason='normal-sources-confirmed-usb-pending', signed_out=True)
        self.assertEqual('blocked', self.group(['pc-01'])[0]['status'])
        self.report(boot=new_boot, source_reason='normal-sources-confirmed-usb-pending', signed_out=True)
        self.assertEqual('pending', self.group(['pc-01'])[0]['status'])

    def test_reboot_closes_unreceived_assignment_and_preserves_history(self):
        self.report()
        self.group()
        new_boot='2026-12-09T12:00:10.000Z'
        # Клиент ещё не видел exam revision 2 и отчитывается за normal revision 1.
        response=self.report(boot=new_boot)
        self.assertEqual('normal', response['mode'])
        self.assertEqual(3, response['revision'])
        self.assertEqual(self.boot, assignment_boot(self.db, 'pc-01', 2))
        self.assertEqual([], self.group())
        self.report(revision=3, boot=new_boot)
        self.assertEqual('pending', self.group()[0]['status'])
        self.assertEqual(new_boot, assignment_boot(self.db, 'pc-01', 4))
        self.assertEqual([(2,'exam-a'),(4,'exam-a')], [tuple(r) for r in self.db.execute('SELECT revision,exam_id FROM assignments WHERE exam_id IS NOT NULL')])

    def test_direct_assignment_without_boot_remains_unbound(self):
        with self.db:
            assign(self.db, 'pc-01', 'exam-a')
        self.assertIsNone(assignment_boot(self.db, 'pc-01', 2))
        response = self.report(revision=2, mode='exam', cleanup=True)
        self.assertEqual('normal', response['mode'])
        self.assertEqual(3, response['revision'])

    def test_explicit_start_is_200_minutes_and_repeat_does_not_extend(self):
        from exam_controller.application.teacher import teacher_command
        from exam_controller.exams.assignments import exam_window
        from datetime import timedelta
        with self.db:
            self.db.execute('DELETE FROM exam_windows')
            self.assertEqual('not-started', exam_window(self.db, 'exam-a', self.now)['state'])
            started = teacher_command(self.db, 1, 1, 'exam-a', 'test', 'start-exam', {}, self.now)
            self.assertEqual(200*60, started['remainingSeconds'])
            repeated = teacher_command(self.db, 1, 1, 'exam-a', 'test', 'start-exam', {}, self.now+timedelta(minutes=20))
            self.assertEqual(started['endsUtc'], repeated['endsUtc'])
            self.assertEqual(180*60, repeated['remainingSeconds'])
            ended = teacher_command(self.db, 1, 1, 'exam-a', 'test', 'end-exam', {}, self.now+timedelta(minutes=25))
            self.assertEqual('ended', ended['state'])
            self.assertEqual(0, ended['remainingSeconds'])
            self.assertEqual(started['endsUtc'], ended['endsUtc'])

    def test_deadline_and_manual_end_close_new_admissions(self):
        from datetime import timedelta
        from exam_controller.application.teacher import teacher_command
        self.report()
        original=self.now
        self.now=self.now+timedelta(minutes=201)
        self.assertEqual('blocked', self.group(['pc-01'])[0]['status'])
        self.now=original
        with self.db:
            teacher_command(self.db, 1, 1, 'exam-a', 'test', 'end-exam', {}, self.now)
        self.assertEqual('blocked', self.group(['pc-01'])[0]['status'])

    def test_group_requires_proven_exit_of_all_interactive_users(self):
        self.report(signed_out=None)
        self.assertEqual([], self.group())
        self.report(signed_out=False)
        self.assertEqual([], self.group())
        self.assertEqual('blocked', self.group(['pc-01'])[0]['status'])
        self.report(signed_out=True)
        self.assertEqual('pending', self.group()[0]['status'])

    def test_signed_out_support_field_is_optional_but_strict_boolean(self):
        import json
        from exam_controller.contracts.errors import RequestError
        from exam_controller.contracts.validation import parse_poll
        support = {'computerName':'PC-01','autoLogon':'disabled','console':'guest-absent'}
        body = {'deviceId':'pc-01','result':None,'client':{'installation':None,'guestState':None,'alert':None,'support':support}}
        parse_poll(json.dumps(body).encode())
        for value in (True, False):
            support['usersSignedOut'] = value
            parse_poll(json.dumps(body).encode())
        for value in (None, 'true', 1):
            support['usersSignedOut'] = value
            with self.assertRaises(RequestError):
                parse_poll(json.dumps(body).encode())

    def start_auto(self, exam='exam-a'):
        from exam_controller.application.teacher import teacher_command
        with self.db:
            return teacher_command(self.db, 1, 1, exam, 'test', 'start-exam', {}, self.now, automatic_lti=True)

    def test_explicit_start_assigns_ready_and_late_poll_joins_same_window(self):
        from datetime import timedelta
        from exam_controller.exams.assignments import exam_window
        self.report()
        started = self.start_auto()
        self.assertEqual('exam-a', self.db.execute('SELECT exam_id FROM assignments ORDER BY revision DESC LIMIT 1').fetchone()[0])
        with self.db:
            second_token = register(self.db, 'pc-02')
        # Late arrival uses the same expiry, not a fresh 200-minute period.
        self.now += timedelta(minutes=20)
        result = dict(revision=1, mode='normal', examId=None, outcome='applied', reason='', fullReady=False,
                      observedUtc=iso_utc(self.now))
        readiness = dict(revision=1, bootUtc=self.boot, observedUtc=iso_utc(self.now), machineReady=False, guestSessionId=None)
        client = dict(installation=dict(version='test',completedUtc=self.boot), guestState='absent',alert=None,
                      support=dict(computerName='PC-02',autoLogon='disabled',console='guest-absent',usersSignedOut=True))
        with patch('exam_controller.contracts.clock.utc_now', return_value=self.now), self.db:
            response = poll(self.db, 'pc-02', second_token, result, readiness, client)
        self.assertEqual('exam-a', response['examId'])
        remaining = exam_window(self.db, 'exam-a', self.now)
        self.assertEqual(started['endsUtc'], remaining['endsUtc'])
        self.assertEqual(started['remainingSeconds']-20*60, remaining['remainingSeconds'])

    def test_automatic_poll_never_reopens_exam_after_reboot(self):
        self.start_auto()
        self.assertEqual('exam', self.report()['mode'])
        new_boot='2026-12-09T12:00:10.000Z'
        self.assertEqual('normal', self.report(boot=new_boot)['mode'])
        self.assertEqual('normal', self.report(revision=3, boot=new_boot)['mode'])
        self.assertEqual('pending', self.group(['pc-01'])[0]['status'])
        self.assertEqual(new_boot, assignment_boot(self.db, 'pc-01', 4))

    def test_late_poll_requires_users_out_and_deadline_open(self):
        from exam_controller.application.teacher import teacher_command
        self.start_auto()
        self.assertEqual('normal', self.report(signed_out=None)['mode'])
        self.assertEqual('normal', self.report(signed_out=False)['mode'])
        with self.db:
            teacher_command(self.db, 1, 1, 'exam-a', 'test', 'end-exam', {}, self.now, automatic_lti=True)
        self.assertEqual('normal', self.report(signed_out=True)['mode'])

    def test_multiple_active_windows_do_not_guess_assignment(self):
        self.start_auto()
        self.start_auto('exam-b')
        self.assertEqual('normal', self.report()['mode'])

    def test_legacy_window_migration_waits_for_explicit_start(self):
        from exam_controller.persistence.database import migrate_exam_windows
        with self.db:
            self.db.execute('DROP TABLE exam_windows')
            self.db.execute('CREATE TABLE exam_windows (exam_id TEXT PRIMARY KEY,started_utc TEXT,ends_utc TEXT,ended_utc TEXT)')
            self.db.execute('INSERT INTO exam_windows VALUES (?,?,?,NULL)', ('exam-a',self.boot,'2026-12-09T15:20:00.000Z'))
        migrate_exam_windows(self.db)
        migrate_exam_windows(self.db)
        self.assertIsNone(self.db.execute('SELECT auto_version FROM exam_windows').fetchone()[0])
        self.assertEqual('normal', self.report()['mode'])
        self.start_auto()
        self.assertEqual('exam-a', self.db.execute('SELECT exam_id FROM assignments ORDER BY revision DESC LIMIT 1').fetchone()[0])

    def test_roster_reset_excludes_hidden_old_installation_from_all_ready_paths(self):
        self.report()
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO teacher_roster (id, reset_utc) VALUES (1, ?)",
                            ('2026-12-09T12:00:05.000Z',))
        self.start_auto()
        self.assertEqual('normal', self.report()['mode'])
        self.assertEqual([], self.group())
        self.assertEqual('blocked', self.group(['pc-01'])[0]['status'])
        self.assertEqual('exam', self.report(install_completed='2026-12-09T12:00:10.000Z')['mode'])
