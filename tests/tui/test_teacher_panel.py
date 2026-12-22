"""Проверки панели без сети. Обмен замещён ответами контроллера."""

from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase

from textual.widgets import Button, Input

from exam_tui.presentation.labels import RED, SELECTED_SCOPE
from exam_tui.presentation.places import place_guidance, place_information
from exam_tui.ui.app import ExamTUI
from exam_tui.ui.dialogs import ConfirmDialog, MessageDialog, PlaceDialog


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
