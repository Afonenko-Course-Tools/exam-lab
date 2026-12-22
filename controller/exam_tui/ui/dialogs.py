"""Диалоги подтверждения и карточка места."""

from typing import ClassVar

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Static

from exam_tui.presentation.labels import ASSIGNMENT_RESULT, RED
from exam_tui.presentation.places import (
    guest_issue,
    place_guidance,
    place_information,
    place_label,
    place_student,
    place_title,
    visible_guest_exit,
    visible_submission,
)


def dialog_layout(text):
    # Короткий вопрос оставляет видимой основную таблицу. Большие списки
    # прокручиваются отдельно от кнопок, включая терминалы 80×24.
    return "dialog short" if len(text) <= 200 and text.count("\n") < 5 else "dialog"


class Dialog(ModalScreen):
    BINDINGS: ClassVar[list[Binding]] = [
        Binding("escape", "cancel", "Закрыть", show=False),
        Binding("pageup", "page_up", "Выше", show=False),
        Binding("pagedown", "page_down", "Ниже", show=False),
    ]

    def action_page_up(self):
        self.query_one(".dialog-content", VerticalScroll).scroll_page_up(animate=False)

    def action_page_down(self):
        self.query_one(".dialog-content", VerticalScroll).scroll_page_down(
            animate=False
        )

    def on_resize(self, event):
        self.set_class(event.size.width <= 80 or event.size.height <= 25, "compact")

    def action_cancel(self):
        self.dismiss(None)


class MessageDialog(Dialog):
    def __init__(self, title, content):
        super().__init__()
        self.title_text = title
        self.content_text = content

    def compose(self) -> ComposeResult:
        with Vertical(classes=dialog_layout(self.content_text)):
            yield Static(self.title_text, classes="dialog-title", markup=False)
            with VerticalScroll(classes="dialog-content"):
                yield Static(self.content_text, markup=False, id="message")
            yield Button("Esc Закрыть", id="close", variant="primary")

    def on_button_pressed(self, event):
        event.stop()
        self.action_cancel()


class ConfirmDialog(Dialog):
    BINDINGS: ClassVar[list[Binding]] = [
        Binding("f5", "confirm", "Подтвердить", show=False)
    ]

    def __init__(self, title, text, *, prompt=None, value=""):
        super().__init__()
        self.title_text = title
        self.message = text
        self.prompt = prompt
        self.value = value

    def compose(self) -> ComposeResult:
        with Vertical(classes=dialog_layout(self.message)):
            yield Static(self.title_text, classes="dialog-title", markup=False)
            with VerticalScroll(classes="dialog-content"):
                yield Static(self.message, markup=False)
            if self.prompt:
                yield Input(
                    value=self.value,
                    placeholder=self.prompt,
                    id="answer",
                    max_length=100,
                )
            yield Static("", id="input-error", markup=False)
            with Horizontal(classes="button-row"):
                yield Button("Esc Отмена", id="cancel")
                yield Button("F5 Подтвердить", id="confirm", variant="primary")
                if len(self.message) > 180:
                    yield Static("PgUp/PgDn", classes="scroll-hint")

    def on_mount(self):
        self.query_one("#answer" if self.prompt else "#cancel").focus()

    def action_confirm(self):
        if self.prompt:
            answer = self.query_one(Input).value.strip()
            if not answer:
                self.query_one("#input-error", Static).update("Заполните поле")
                return
            self.dismiss(answer)
        else:
            self.dismiss(True)

    def on_input_submitted(self, event):
        self.action_confirm()

    def on_button_pressed(self, event):
        event.stop()
        if event.button.id == "confirm":
            self.action_confirm()
        else:
            self.action_cancel()


class PlaceDialog(Dialog):
    BINDINGS: ClassVar[list[Binding]] = [
        Binding(key, f"choose('{name}')", show=False)
        for key, name in (
            ("1", "guest"),
            ("2", "submit"),
            ("3", "dismiss-alert"),
            ("4", "recover-normal"),
            ("5", "bind"),
            ("6", "move"),
            ("f3", "details"),
        )
    ]

    def action_choose(self, name):
        for button in self.query(f"#{name}").results(Button):
            button.press()

    def __init__(self, detail, exam_id, owner, *, manual=False):
        super().__init__()
        self.detail = detail
        self.exam_id = exam_id
        self.owner = owner
        self.manual = manual

    def compose(self) -> ComposeResult:
        row = self.detail
        name = place_title(row, manual=self.manual)
        can_dismiss = any(
            alert["current"] and alert["status"] in ("received", "shown")
            for alert in row["alerts"]
        )
        student = place_student(row, manual=self.manual)
        network_pending = row.get("networkPhasePending") or row.get(
            "networkLoginPending"
        )
        pending = network_pending or guest_issue(row)
        guest_confirmable = (
            row["guestState"] == "present" and bool(student) and not pending
        )
        can_submit = (row["guestReady"] and student and not pending) or (
            row.get("canSubmitAfterExit")
            and not pending
            and visible_guest_exit(row, manual=self.manual)
        )
        with Vertical(classes="dialog"):
            yield Static(name, classes="dialog-title", markup=False)
            with VerticalScroll(classes="dialog-content"):
                yield Static(
                    place_information(
                        row, self.exam_id, owner=self.owner, manual=self.manual
                    ),
                    markup=False,
                )
            if self.manual:
                with Horizontal(classes="button-row"):
                    yield Button("5 Назначить ФИО", id="bind")
                    yield Button("6 Пересадить", id="move", disabled=not row["student"])
            with Horizontal(classes="button-row"):
                yield Button(
                    "1 Сверить Guest",
                    id="guest",
                    disabled=not (guest_confirmable and row["machineReady"]),
                )
                yield Button(
                    "2 Сдача",
                    id="submit",
                    variant="success",
                    disabled=not can_submit
                    or visible_submission(row, manual=self.manual),
                )
                if self.owner:
                    yield Button(
                        "3 Снять тревогу",
                        id="dismiss-alert",
                        variant="error",
                        disabled=not can_dismiss,
                    )
            if self.owner and row.get("canRecoverNormal"):
                yield Button("4 Восстановить обычный режим", id="recover-normal")
            with Horizontal(classes="button-row"):
                yield Button("F3 Отчёт", id="details")
                yield Button("Esc Закрыть", id="close")

    def on_button_pressed(self, event):
        event.stop()
        self.dismiss(None if event.button.id == "close" else event.button.id)


class GroupDialog(MessageDialog):
    def __init__(self, mode, results, exam, *, owner=False, manual=False, labels=None):
        super().__init__(
            "Экзамен · результаты по ПК"
            if mode == "exam"
            else "Обычный режим · результаты по ПК",
            "",
        )
        self.mode = mode
        self.results = results
        self.exam = exam
        self.owner = owner
        self.manual = manual
        self.labels = labels or {}

    def update_reports(self, rows, *, fresh=True):
        report = Text()
        if not fresh:
            report.append(
                "Нет связи с контроллером. Последняя сводка устарела. "
                "Не входите в Guest.\n\n",
                RED,
            )
        for entry in self.results:
            device = entry["deviceId"]
            label, color = ASSIGNMENT_RESULT[entry["status"]]
            name = self.labels.get(device) or place_label(rows.get(device))
            report.append(f"{name} · ", "bold")
            if entry["status"] == "blocked":
                report.append(f"{label} · {entry['reason']}", color)
            elif not fresh:
                report.append("Сводка устарела", RED)
            else:
                row = rows.get(device)
                if (
                    row
                    and row["assignedMode"] == self.mode
                    and (self.mode == "normal" or row["examId"] == self.exam)
                ):
                    state = place_guidance(
                        row, self.exam, owner=self.owner, manual=self.manual
                    )
                    if entry["status"] == "unchanged":
                        report.append(f"{label} · ", color)
                    report.append(*state)
                else:
                    report.append(f"{label} · ждём свежий отчёт ПК", color)
            report.append("\n")
        self.query_one(".dialog", Vertical).set_class(
            dialog_layout(report.plain) == "dialog short", "short"
        )
        self.query_one("#message", Static).update(report)
