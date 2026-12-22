"""Проверки панели без сети. Обмен замещён ответами контроллера."""

from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase

from exam_tui.presentation.labels import RED, SELECTED_SCOPE, YELLOW
from exam_tui.presentation.places import (
    place_guidance,
    place_information,
    visible_report,
)
from exam_tui.ui.app import ExamTUI
from exam_tui.ui.dialogs import ConfirmDialog, GroupDialog, MessageDialog, PlaceDialog
from textual.widgets import Button, Input, Static


def computer(number, *, blocked=False):
    return {
        "deviceId": f"record-{number}",
        "computerName": f"ПК-{number:02}",
        "adminName": f"Класс-{number}",
        "displayName": "ПК",
        "guestState": "absent",
        "connection": "fresh",
        "installation": {"status": "installed", "version": "88c90d4"},
        "student": None,
        "guestReady": False,
        "machineReady": False,
        "examId": None,
        "assignedMode": "normal",
        "reportStatus": "source-applied",
        "reportReason": "normal-sources-confirmed-usb-pending",
        "alert": None,
        "alerts": [],
        "submitted": False,
        "examAdmission": {
            "ready": not blocked,
            "reason": "ПК отстаёт на 114 с" if blocked else "Можно назначить",
            "action": "Проверьте часы Windows и синхронизируйте время. Нажмите R и повторите назначение."
            if blocked
            else "Выберите ПК и нажмите E.",
            "code": "clock-behind" if blocked else "ready",
        },
    }


def assigned_pc(**fields):
    row = computer(1)
    row.update(
        assignedMode="exam",
        examId=SELECTED_SCOPE,
        examAdmission={"ready": True, "code": "assigned"},
        guestState=None,
        reportStatus="pending",
        reportReason=None,
        connectionAgeSeconds=3,
    )
    row.update(fields)
    return row


class OfflinePanel(ExamTUI):
    POLL_SECONDS = 60

    def __init__(self):
        super().__init__(SimpleNamespace(version="88c90d4", exam=SELECTED_SCOPE))
        self.sample = [computer(1, blocked=True), computer(2), computer(3)]
        self.commands = []

    async def request(self, scope, action, **fields):
        if action == "list":
            return {
                "owner": True,
                "selectedId": SELECTED_SCOPE,
                "places": self.sample,
                "examWindow": {"state": "not-started"},
            }
        if action == "details":
            return next(
                row for row in self.sample if row["deviceId"] == fields["deviceId"]
            )
        self.commands.append((action, fields))
        raise ValueError("Только локальная проверка")


def screen_text(app):
    return "\n".join(
        line.text.rstrip() for line in app.screen._compositor.render_strips()
    )


class TeacherPanelTests(IsolatedAsyncioTestCase):
    async def test_preparation_does_not_authorize_guest(self):
        app = OfflinePanel()
        row = assigned_pc(preparationPending=True)
        app.sample = [row]
        async with app.run_test(size=(80, 24)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            self.assertIn("Ждём ответ ПК", screen_text(app))
            self.assertIn("Не входите в Guest", screen_text(app))
            row.update(
                connection="stale", reportStatus="offline", connectionAgeSeconds=58
            )
            app.reload()
            await app.workers.wait_for_complete()
            await pilot.pause()
            self.assertEqual("Ждём", app.table.get_cell("record-1", "connection").plain)
            self.assertIn("Ждём ответ ПК 58 с", screen_text(app))
            self.assertNotIn("Проверьте питание", screen_text(app))
            self.assertNotIn("Можно входить", screen_text(app))
            group = GroupDialog(
                "exam", [{"deviceId": "record-1", "status": "pending"}], SELECTED_SCOPE
            )
            await app.push_screen(group)
            group.update_reports(app.rows)
            message = group.query_one("#message", Static)
            self.assertIn("Последний опрос 58 с назад", message.content.plain)
            row.update(preparationPending=False, connectionAgeSeconds=120)
            group.update_reports(app.rows)
            self.assertIn("Нет свежей связи", message.content.plain)
            row.update(
                connection="fresh",
                connectionAgeSeconds=2,
                guestState="absent",
                reportStatus="source-applied",
                reportReason="machine-policies-only",
                machineReady=True,
            )
            group.update_reports(app.rows)
            self.assertIn("Можно входить", message.content.plain)
            group.update_reports(app.rows, fresh=False)
            self.assertIn("Нет связи с контроллером", message.content.plain)
            self.assertNotIn("Можно входить", message.content.plain)
            self.assertFalse(app.commands)

    async def test_unknown_guest_invalidates_open_permission(self):
        app = OfflinePanel()
        row = assigned_pc(
            machineReady=True,
            guestState="absent",
            reportStatus="source-applied",
            reportReason="machine-policies-only",
        )
        app.sample = [row]
        async with app.run_test(size=(80, 24)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.press("enter")
            await app.workers.wait_for_complete()
            self.assertIsInstance(app.screen, PlaceDialog)
            self.assertIn("Можно входить", screen_text(app))
            app.sample = [
                assigned_pc(guestState="unknown", guestIssue="application-unverified")
            ]
            app.reload()
            await app.workers.wait_for_complete()
            await pilot.pause()
            self.assertIs(app.screen, app.screen_stack[0])
            self.assertIn("Проверить ПО", screen_text(app))
            self.assertIn("Не начинайте работу", screen_text(app))
            self.assertNotIn("Можно входить", screen_text(app))
            self.assertFalse(app.commands)

    def test_file_check_is_waiting_until_verified_or_failed(self):
        row = assigned_pc(guestState="unknown", guestIssue="files-checking")
        self.assertEqual(
            ("Проверка файлов", YELLOW), place_guidance(row, SELECTED_SCOPE, brief=True)
        )
        info = place_information(row, SELECTED_SCOPE).plain
        self.assertIn("Дождитесь", info)
        for phrase in ("администратора", "проблема", "Можно входить", "Можно начинать"):
            self.assertNotIn(phrase, info)
        row.update(connection="stale", reportStatus="offline", connectionAgeSeconds=45)
        self.assertIn("Нет свежей связи", place_guidance(row, SELECTED_SCOPE)[0])
        row.update(connection="fresh", reportStatus="pending", guestIssue="files-unverified")
        message, color = place_guidance(row, SELECTED_SCOPE)
        self.assertEqual(RED, color)
        self.assertIn("Ограничения доступа к файлам не подтверждены", message)
        self.assertIn("Не начинайте работу", message)
        row["alert"] = {"current": True, "status": "shown"}
        self.assertEqual(("Позвать владельца.", RED), place_guidance(row, SELECTED_SCOPE))

    def test_guest_issues_are_localized_and_never_expose_raw_detail(self):
        for issue, text in (
            ("application-unverified", "непроверенное приложение"),
            ("strict-guest-not-ready", "Защита Guest не подтверждена"),
            ("guest-browser-not-ready", "Браузер Guest не готов"),
            ("wazuh-not-running", "не запущена служба Wazuh"),
            ("guest-unconfirmed", "Состояние Guest не подтверждено"),
            (None, "Состояние Guest не подтверждено"),
            ("untrusted.exe", "Состояние Guest не подтверждено"),
        ):
            row = assigned_pc(guestState="unknown", guestIssue=issue)
            info = place_information(row, SELECTED_SCOPE).plain
            self.assertIn(text, info)
            self.assertIn("Не начинайте работу", info)
            self.assertNotIn("untrusted.exe", info)
            self.assertNotIn("untrusted.exe", str(visible_report({"support": row})))
            self.assertNotIn("Можно входить", info)
            row["alert"] = {"current": True, "status": "shown"}
            self.assertEqual(
                ("Позвать владельца.", RED), place_guidance(row, SELECTED_SCOPE)
            )
            row.update(reportStatus="blocked", reportReason="full-not-ready")
            self.assertEqual(
                ("Нет допуска", RED), place_guidance(row, SELECTED_SCOPE, brief=True)
            )

    async def test_clock_and_safe_confirmation(self):
        app = OfflinePanel()
        async with app.run_test(size=(80, 24)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            screen = screen_text(app)
            for label in (
                "ПК отстаёт на 114 с",
                "Проверьте часы Windows",
                "Пробел",
                "E Экзамен",
                "N Обычный",
            ):
                self.assertIn(label, screen)
            await pilot.press("у")
            self.assertIsInstance(app.screen, MessageDialog)
            self.assertIn("ПК отстаёт", screen_text(app))
            await pilot.press("escape", "down", "space", "E")
            self.assertIsInstance(app.screen, ConfirmDialog)
            self.assertIs(app.focused, app.screen.query_one("#cancel"))
            self.assertIn("F5 Подтвердить", screen_text(app))
            await pilot.press("e", "space", "n", "enter")
            self.assertFalse(app.commands)
            self.assertIs(app.screen, app.screen_stack[0])
            await pilot.press("У", "f5")
            await app.workers.wait_for_complete()
            self.assertEqual(app.commands, [("exam", {"devices": ["record-2"]})])

    async def test_mouse_and_keyboard_from_toolbar_and_place(self):
        app = OfflinePanel()
        async with app.run_test(size=(120, 40)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            self.assertTrue(await pilot.click("#places", offset=(1, 2)))
            self.assertEqual("record-2", app.cursor_device())
            self.assertTrue(await pilot.click("#mark"))
            self.assertEqual({"record-2"}, app.marked)
            self.assertIs(app.focused, app.table)
            app.query_one("#exam", Button).focus()
            await pilot.press("space")
            self.assertFalse(app.marked)
            self.assertEqual(app.screen, app.screen_stack[0])
            self.assertTrue(await pilot.click("#exam"))
            self.assertIn("ПК-02", app.screen.message)
            self.assertTrue(await pilot.click("#cancel"))
            self.assertFalse(app.commands)
            self.assertTrue(await pilot.click("#actions"))
            await app.workers.wait_for_complete()
            self.assertIsInstance(app.screen, PlaceDialog)
            self.assertIn("F3 Отчёт", screen_text(app))
            await pilot.press("1", "2", "3", "4", "5", "6", "у", "т")
            self.assertIsInstance(app.screen, PlaceDialog)
            self.assertFalse(app.commands)
            await pilot.press("escape", "т")
            self.assertIsInstance(app.screen, ConfirmDialog)
            self.assertIn("обычный режим", app.screen.message)
            await pilot.press("escape", "e")
            self.assertIsInstance(app.screen, ConfirmDialog)
            self.assertTrue(await pilot.click("#confirm"))
            await app.workers.wait_for_complete()
            self.assertEqual([("exam", {"devices": ["record-2"]})], app.commands)

    async def test_30_pcs_skip_blocked_and_freeze_selection(self):
        app = OfflinePanel()
        app.sample = [computer(n, blocked=n % 3 == 0) for n in range(1, 31)]
        async with app.run_test(size=(80, 24)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            app.marked = set(app.rows)
            await pilot.press("e")
            self.assertIsInstance(app.screen, ConfirmDialog)
            self.assertIn("пропущено 10", screen_text(app))
            self.assertIn("ПК-30 · Класс-30 · ПК отстаёт на 114 с", app.screen.message)
            self.assertIn("F5 Подтвердить", screen_text(app))
            await pilot.press(
                "pagedown", "pagedown", "pagedown", "pagedown", "pagedown"
            )
            self.assertIn("ПК-30", screen_text(app))
            app.sample = [computer(n) for n in range(1, 31)]
            app.reload()
            await app.workers.wait_for_complete()
            self.assertIsInstance(app.screen, ConfirmDialog)
            self.assertTrue(await pilot.click("#confirm"))
            await app.workers.wait_for_complete()
            expected = [f"record-{n}" for n in range(1, 31) if n % 3]
            self.assertEqual([("exam", {"devices": expected})], app.commands)

    async def test_prompt_respects_russian_text_and_escape(self):
        app = OfflinePanel()
        async with app.run_test(size=(80, 24)) as pilot:
            await app.workers.wait_for_complete()
            await app.push_screen(ConfirmDialog("Имя", "Проверка", prompt="Имя"))
            await pilot.press("у", "т", " ", "к", "й")
            self.assertEqual("ут кй", app.screen.query_one(Input).value)
            await pilot.press("escape")
            self.assertFalse(app.commands)
            self.assertIs(app.screen, app.screen_stack[0])

    async def test_no_reassignment_if_already_assigned_at_confirmation(self):
        app = OfflinePanel()
        app.sample[0].update(
            assignedMode="exam",
            examId=SELECTED_SCOPE,
            reportReason="machine-policies-only",
            examAdmission={
                "ready": True,
                "code": "assigned",
                "reason": "Уже назначен",
                "action": "Проверьте отчёт.",
            },
        )
        async with app.run_test(size=(80, 24)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.press("e", "f5")
            self.assertIsInstance(app.screen, MessageDialog)
            self.assertIn("Без изменений", screen_text(app))
            self.assertFalse(app.commands)
            await pilot.press("escape", "space", "down", "space", "e")
            self.assertIsInstance(app.screen, ConfirmDialog)
            self.assertIn(
                "Без изменений · экзамен уже назначен\nПК-01", app.screen.message
            )
            app.sample[0] = computer(1)
            app.reload()
            await app.workers.wait_for_complete()
            await pilot.press("f5")
            await app.workers.wait_for_complete()
            self.assertEqual([("exam", {"devices": ["record-2"]})], app.commands)

    def test_failed_command_takes_priority_over_new_admission(self):
        for scope in (SELECTED_SCOPE, "manual", "file-trace-test"):
            for status in ("blocked", "error"):
                row = computer(2)
                row.update(reportStatus=status, reportReason="local-normal-incomplete")
                self.assertEqual(
                    place_guidance(row, scope, manual=True),
                    ("Локальное снятие ограничений не завершено", RED),
                )
                info = place_information(row, scope, manual=True).plain
                self.assertLess(
                    info.index("Локальное снятие"),
                    info.index("Прогноз E · Можно назначить"),
                )
