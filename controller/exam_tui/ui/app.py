"""Жизненный цикл Textual и координация действий преподавателя."""

from pathlib import Path
from textual.app import App
from textual.binding import Binding
from textual.widgets import Button
from textual.app import ComposeResult
from textual.widgets import DataTable
from textual.containers import Grid
from textual.containers import Horizontal
from textual.widgets import Static
from rich.text import Text
from textual.containers import Vertical
from zoneinfo import ZoneInfo
import asyncio
from datetime import datetime
import json
from textual import work
from exam_tui.transport.client import ExamScope, call
from exam_tui.ui.dialogs import (
    ConfirmDialog,
    Dialog,
    GroupDialog,
    MessageDialog,
    PlaceDialog,
)
from exam_tui.presentation.labels import (
    ALERT,
    CONNECTION,
    CONNECTION_BRIEF,
    CYAN,
    FILE_TRACE_LABEL,
    GREEN,
    HEADING,
    HELP,
    INSTALLATION,
    RED,
    REGULAR_LABEL,
    SESSION_FIELDS,
    SELECTED_SCOPE,
    SELECTED_HELP,
    YELLOW,
)
from exam_tui.presentation.places import (
    alert_label,
    exam_places,
    place_guidance,
    place_information,
    place_label,
    place_student,
    place_title,
    reported_mode,
    visible_guest_exit,
    visible_report,
    visible_submission,
)


class ExamTUI(App):
    ENABLE_COMMAND_PALETTE = False
    POLL_SECONDS = 3.0
    CSS_PATH = Path(__file__).with_name("styles") / "app.tcss"
    BINDINGS = [
        Binding("s", "exam_window('start-exam')", "Начать 200 мин", show=False),
        Binding("x", "exam_window('end-exam')", "Завершить допуск", show=False),
        Binding("space", "toggle_mark", "Отметить", show=False),
        Binding("a", "mark_exam", "Места экзамена", show=False),
        Binding("e", "group('exam')", "Экзамен", show=False),
        Binding("n", "group('normal')", "Обычный", show=False),
        Binding("f1", "help", "Справка", show=False),
        Binding("f2", "switch_exam", "Сменить экзамен", show=False),
        Binding("r", "reload", "Обновить", show=False),
        Binding("q", "quit", "Выход", show=False),
    ]

    def __init__(self, args):
        super().__init__()
        self.theme = "textual-light"
        self.args = args
        self.file_trace_exam = getattr(args, "file_trace_exam", None)
        self.manual_pilot = getattr(args, "manual_pilot", False)
        self.scope = ExamScope(args.exam)
        self.exam_window = None
        self.rows = {}
        self.shown_ids = ()
        self.columns = ()
        self.row_heights = ()
        self.owner = False
        self.marked = set()
        self.updated = None
        self.connected = False
        self.refreshing = False
        self.mutating = False
        self.request_lock = asyncio.Lock()
        self.active_group = None
        self.terminal_width = 80

    def compose(self) -> ComposeResult:
        yield Static(id="banner", markup=False)
        if self.file_trace_exam:
            with Horizontal(id="scope-controls") as scope_controls:
                scope_controls.display = False
                yield Static(id="scope-state", markup=False)
                yield Button(
                    FILE_TRACE_LABEL,
                    id="switch-exam",
                    tooltip="Сменить открытый список · F2",
                )
        yield Static("Подключение к контроллеру…", id="summary", markup=False)
        with Vertical(id="places-panel"):
            yield DataTable(
                id="places",
                cursor_type="row",
                zebra_stripes=True,
                fixed_columns=2,
                show_row_labels=False,
            )
            yield Static("Загрузка списка ПК…", id="places-empty", markup=False)
        yield Static("Выберите место", id="selected", markup=False)
        yield Static(id="notice", markup=False)
        with Grid(classes="toolbar"):
            yield Button("Отметить", id="mark")
            yield Button(
                "Группа", id="mark-exam", tooltip="Отметить все места этого экзамена"
            )
            yield Button("Действия", id="actions")
            yield Button("Справка", id="help")
        with Grid(id="mode-actions", classes="toolbar"):
            yield Button("Включить экзамен", id="exam", variant="primary")
            yield Button(
                "Все готовые ПК",
                id="exam-ready",
                tooltip="Назначить экзамен всем активным готовым ПК после выхода всех пользователей",
            )
            yield Button("Вернуть в обычный режим", id="normal", variant="success")
        yield Static(
            "↑↓ Место  Enter Действия  S Старт  X Конец допуска  R Обновить  Q Выйти",
            id="key-hint",
            markup=False,
        )

    @property
    def table(self):
        return self.query_one("#places", DataTable)

    @property
    def file_trace_active(self):
        return self.scope.exam_id == self.file_trace_exam

    @property
    def selected_mode(self):
        return self.args.exam == SELECTED_SCOPE and not self.file_trace_active

    @property
    def manual_placement(self):
        return self.owner and (self.file_trace_active or self.manual_pilot)

    def on_mount(self):
        self.terminal_width = self.size.width
        self.query_one("#places-panel").border_title = "Рабочие места"
        self.table.focus()
        self.update_layout()
        self.set_interval(self.POLL_SECONDS, self.reload)
        self.reload()

    def on_resize(self, event):
        self.terminal_width = event.size.width
        if self.is_mounted:
            self.call_after_refresh(self.update_layout)

    def update_layout(self):
        compact = self.terminal_width < 72
        self.screen_stack[0].set_class(compact, "compact")
        if self.selected_mode:
            hints = "Пробел Выбор  E Экзамен  N Обычный  X Конец  F1 Справка"
        elif compact:
            hints = "↑↓ Место  Enter Меню  S Старт  X Конец  F1 Справка  Q Выйти"
        else:
            hints = "↑↓ Место  Enter Действия  S Старт  X Конец допуска  R Обновить  Q Выйти"
        self.query_one("#key-hint", Static).update(hints)
        self.render_table()
        self.update_summary()

    async def request(self, scope, action, **fields):
        async with self.request_lock:
            return await asyncio.to_thread(
                call, self.args, action, exam_id=scope.exam_id, **fields
            )

    def action_reload(self):
        if self.screen is self.screen_stack[0]:
            self.reload()

    @work
    async def reload(self):
        if self.refreshing or self.mutating:
            return
        self.refreshing = True
        scope = self.scope
        try:
            lookup = ExamScope(SELECTED_SCOPE) if self.selected_mode else scope
            summary = await self.request(lookup, "list")
            if lookup.exam_id == SELECTED_SCOPE and not summary.get("selectedId"):
                raise ValueError("Обновите контроллер для назначения по выбору ПК")
        except (OSError, ValueError) as error:
            if scope != self.scope:
                return
            self.connected = False
            self.update_summary()
            self.notice(f"Нет связи с контроллером · {error}", RED)
            if self.active_group and self.active_group.is_mounted:
                self.active_group.update_reports(self.rows, fresh=False)
        else:
            if scope != self.scope:
                return
            if self.selected_mode and summary["selectedId"] != scope.exam_id:
                if isinstance(self.screen, Dialog):
                    self.screen.dismiss(None)
                self.select_exam(summary["selectedId"])
                scope = self.scope
            self.owner = summary["owner"]
            self.exam_window = summary.get("examWindow")
            if self.file_trace_active and not self.owner:
                if isinstance(self.screen, Dialog):
                    self.screen.dismiss(None)
                self.select_exam(self.args.exam)
                return
            if not self.connected:
                self.notice(
                    "Связь с контроллером восстановлена" if self.updated else ""
                )
            self.connected = True
            self.updated = datetime.now().astimezone()
            self.rows = {row["deviceId"]: row for row in summary["places"]}
            self.marked.intersection_update(self.rows)
            self.render_table()
            self.update_summary()
            group = self.active_group
            if group and group.is_mounted:
                group.update_reports(self.rows)
        finally:
            self.refreshing = False
            if scope != self.scope:
                self.reload()

    def select_exam(self, exam_id):
        self.scope = ExamScope(exam_id, self.scope.generation + 1)
        self.rows.clear()
        self.exam_window = None
        self.marked.clear()
        self.updated = None
        self.connected = False
        self.notice("")
        self.update_layout()
        if not self.refreshing:
            self.reload()

    def action_switch_exam(self):
        if (
            self.screen is not self.screen_stack[0]
            or not self.file_trace_exam
            or not self.owner
            or self.mutating
        ):
            return
        self.select_exam(
            self.args.exam if self.file_trace_active else self.file_trace_exam
        )

    def cursor_device(self):
        index = self.table.cursor_row
        return self.shown_ids[index] if 0 <= index < len(self.shown_ids) else None

    def notice(self, value, style=""):
        self.query_one("#notice", Static).update(Text(value, style=style))

    def update_summary(self):
        banner = Text("Экзаменационные места", style=f"bold {HEADING}")
        if self.manual_placement:
            banner.append("  ·  Ручная проба", f"bold {YELLOW}")
        label = "Выбранные ПК" if self.selected_mode else self.scope.exam_id
        banner.append(f"  {label} · {self.args.version[:12]}")
        if self.owner:
            banner.append("  ·  Владелец", f"bold {GREEN}")
        window = self.exam_window
        if window:
            if window["state"] == "active":
                remaining = window["remainingSeconds"]
                end_time = (
                    datetime.fromisoformat(window["endsUtc"].replace("Z", "+00:00"))
                    .astimezone(ZoneInfo("Europe/Minsk"))
                    .strftime("%H:%M")
                )
                banner.append(
                    f" · Осталось {remaining // 60}:{remaining % 60:02d} · Конец {end_time} (Минск)",
                    GREEN,
                )
            elif window["state"] == "ended":
                banner.append(" · Допуск завершён", YELLOW)
            else:
                banner.append(" · E Назначить на 200 минут" if self.selected_mode else " · S Начать 200 минут", CYAN)
        ready_button = self.query_one("#exam-ready", Button)
        ready_button.display = not self.selected_mode
        ready_button.label = (
            "Старт 200 мин"
            if not window or window["state"] == "not-started"
            else "Все готовые ПК"
        )
        ready_button.disabled = (
            not self.connected
            or self.mutating
            or bool(window and window["state"] == "ended")
        )
        self.query_one("#banner", Static).update(banner)
        if self.file_trace_exam:
            self.query_one("#scope-controls", Horizontal).display = self.owner
            label = FILE_TRACE_LABEL if self.file_trace_active else REGULAR_LABEL
            color = YELLOW if self.file_trace_active else CYAN
            self.query_one("#scope-state", Static).update(
                Text(f"Список · {label}", f"bold {color}")
            )
            switch = self.query_one("#switch-exam", Button)
            switch.label = REGULAR_LABEL if self.file_trace_active else FILE_TRACE_LABEL
            switch.variant = "default" if self.file_trace_active else "warning"
        rows = self.rows.values()
        fresh = sum(row["connection"] == "fresh" for row in rows)
        alerts = sum(
            bool(
                row["alert"]
                and row["alert"]["current"]
                and row["alert"]["status"] != "acknowledged"
            )
            for row in rows
        )
        ready = sum(
            row["guestReady"] and bool(place_student(row, manual=self.manual_placement))
            for row in rows
        )
        compact = self.terminal_width < 72
        divider = " · " if compact else "  ·  "
        line = Text(f"Опрос ПК {fresh}/{len(rows)}{divider}Guest {ready}{divider}")
        line.append(
            f"{'Трев.' if compact else 'Тревоги'} {alerts}",
            f"bold {RED}" if alerts else "",
        )
        line.append(f"{divider}Метки {len(self.marked)}{divider}")
        stamp = self.updated.strftime("%H:%M:%S") if self.updated else None
        if self.connected:
            line.append(f"Сводка {stamp}", GREEN)
        else:
            line.append(f"Сводка {stamp} устарела" if stamp else "Связь…", YELLOW)
        self.query_one("#summary", Static).update(line)
        self.update_selection()

    def update_selection(self):
        device = self.cursor_device()
        row = self.rows.get(device)
        if row:
            heading = place_title(row, manual=self.manual_placement)
            info = Text(overflow="ellipsis", no_wrap=True)
            info.append(heading, f"bold {HEADING}")
            if self.marked:
                info.append(f" · Команды для отмеченных ПК ({len(self.marked)})")
            if not self.connected:
                info.append(" · устаревшая сводка", YELLOW)
            info.append("\n")
            info.append_text(
                place_information(
                    row,
                    self.scope.exam_id,
                    compact=True,
                    owner=self.owner,
                    manual=self.manual_placement,
                )
            )
        else:
            info = Text("Выберите место", style="dim")
        selected = self.query_one("#selected", Static)
        if selected.content != info:
            selected.update(info)
        for name in ("actions", "mark", "mark-exam", "exam", "normal"):
            available = device is not None and (
                name in ("mark", "mark-exam") or (self.connected and not self.mutating)
            )
            self.query_one(f"#{name}", Button).disabled = not available
        if self.file_trace_exam:
            self.query_one("#switch-exam", Button).disabled = self.mutating

    def table_values(self, row):
        device = row["deviceId"]
        mark = Text("✓", f"bold {GREEN}") if device in self.marked else Text("·", "dim")
        person = Text(
            row.get("computerName") or place_label(row), style=f"bold {HEADING}"
        )
        student = place_student(row, manual=self.manual_placement)
        if student and row.get("sessionStudentSource") != "lti":
            person.append(" · вручную", YELLOW)
        person.append(
            f" · {student}" if student else " · —", style="" if student else "dim"
        )
        if admin := row.get("adminName"):
            person.append(f"\nАдмин · {admin}", CYAN)
        installation_symbol, color, _ = INSTALLATION[row["installation"]["status"]]
        installation = Text(installation_symbol, color)
        version = row["installation"].get("version")
        if version:
            installation.append(f" {version}")
        elif row["connection"] != "fresh":
            installation = Text("—", "dim")
        connection = Text(
            CONNECTION_BRIEF[row["connection"]], CONNECTION[row["connection"]][1]
        )
        alert = row["alert"]
        alert_visible = alert and (
            alert["current"]
            or (
                row["examId"] == self.scope.exam_id
                and alert["status"] == "acknowledged"
            )
        )
        return {
            "mark": mark,
            "place": person,
            "version": installation,
            "mode": Text(*reported_mode(row)),
            "connection": connection,
            "action": Text(
                *place_guidance(
                    row,
                    self.scope.exam_id,
                    brief=True,
                    owner=self.owner,
                    manual=self.manual_placement,
                )
            ),
            "alert": Text(*ALERT[alert["status"]])
            if alert_visible
            else Text("—", "dim"),
        }

    def row_cells(self, device, columns):
        values = self.table_values(self.rows[device])
        for key, _, width in columns:
            value = values[key]
            lines = value.split("\n")
            for line in lines:
                line.truncate(width, overflow="ellipsis")
            yield Text("\n").join(lines)

    def render_table(self):
        table = self.table
        # The panel has one cell of margin and one border cell on each side.
        available = max(54, self.terminal_width) - 4
        columns = [("mark", "•", 1), ("place", "ПК · Студент", 0)]
        if self.terminal_width >= 72:
            columns.append(("version", "Версия", 7))
        columns.extend(
            (
                ("mode", "Режим", 8),
                ("connection", "Связь", 5),
                ("action", "Действие", 17),
            )
        )
        if self.terminal_width >= 100:
            columns.append(("alert", "Тревога", 10))
        # Two padding cells per column and one cell for the scrollbar.
        place_width = available - sum(width + 2 for _, _, width in columns) - 1
        columns[1] = (
            "place",
            "ПК · Студент" if place_width >= 12 else "Место",
            place_width,
        )
        widths = tuple(width for _, _, width in columns)
        ids = tuple(self.rows)
        heights = tuple(
            2 if self.rows[device].get("adminName") else 1 for device in ids
        )
        current = self.cursor_device()
        old_index = table.cursor_row
        old_y = table.scroll_y
        if (
            ids != self.shown_ids
            or widths != self.columns
            or heights != self.row_heights
        ):
            table.clear(columns=True)
            for key, label, width in columns:
                table.add_column(label, width=width, key=key)
            for device, height in zip(ids, heights):
                table.add_row(
                    *self.row_cells(device, columns), key=device, height=height
                )
            self.columns = widths
            self.shown_ids = ids
            self.row_heights = heights
            if ids:
                new_index = (
                    ids.index(current)
                    if current in self.rows
                    else min(old_index, len(ids) - 1)
                )
                table.move_cursor(row=new_index, scroll=False)
                table.call_after_refresh(
                    table.scroll_to,
                    y=max(0, old_y + new_index - old_index),
                    animate=False,
                )
        else:
            for device in ids:
                for (column, _, _), value in zip(
                    columns, self.row_cells(device, columns)
                ):
                    if table.get_cell(device, column) != value:
                        table.update_cell(device, column, value)
        empty = self.query_one("#places-empty", Static)
        empty.display = not ids
        if not ids:
            empty.update(
                "Нет зарегистрированных ПК" if self.connected else "Ожидается список ПК"
            )
        self.update_selection()

    def on_data_table_row_highlighted(self, event):
        self.update_selection()

    def on_data_table_row_selected(self, event):
        self.open_place()

    def action_toggle_mark(self):
        if self.screen is not self.screen_stack[0]:
            return
        device = self.cursor_device()
        if device:
            self.marked.symmetric_difference_update({device})
            self.render_table()
            self.update_summary()

    def action_mark_exam(self):
        if self.screen is not self.screen_stack[0]:
            return
        eligible = exam_places(
            self.rows.values(), self.scope.exam_id, manual=self.manual_placement
        )
        if not eligible:
            self.notice("Пока нет назначенных мест этого экзамена", YELLOW)
        else:
            self.marked = set() if self.marked == eligible else eligible
            self.render_table()
            self.update_summary()

    def action_help(self):
        if self.screen is self.screen_stack[0]:
            scope_help = ""
            if self.file_trace_exam and self.owner:
                scope_help = (
                    "\n\nF2  Сменить список экзамена. После смены выберите ПК и отдельно подтвердите назначение."
                    + ("" if self.selected_mode else f"\nОткрытый экзамен {self.scope.exam_id}.")
                )
            self.push_screen(
                MessageDialog(
                    "Управление",
                    f"{SELECTED_HELP if self.selected_mode else HELP}{scope_help}\n\nОжидаемый выпуск {self.args.version}",
                )
            )

    def scoped_message(self, message):
        if self.file_trace_active:
            return f"{FILE_TRACE_LABEL} · {self.scope.exam_id}\n{message}"
        return message

    def action_group(self, mode):
        if (
            self.screen is not self.screen_stack[0]
            or not self.connected
            or self.mutating
        ):
            return
        selection = sorted(self.marked) if self.marked else [self.cursor_device()]
        if selection == [None]:
            return
        if len(selection) > 100:
            self.notice("Контроллер принимает до 100 ПК за одно действие", YELLOW)
            return
        title = "Включить экзамен" if mode == "exam" else "Вернуть в обычный режим"
        labels = [place_label(self.rows[device]) for device in selection]
        target = (
            labels[0]
            if len(labels) == 1
            else f"Мест выбрано {len(labels)}\n{', '.join(labels)}"
        )
        if mode == "exam" and self.scope.exam_id == SELECTED_SCOPE:
            target += "\nОткрыть допуск на 200 минут только для выбранных ПК?"
        fields = {"devices": selection}
        if mode == "normal":
            fields["targets"] = {
                device: session
                for device in selection
                if visible_submission(self.rows[device], manual=self.manual_placement)
                and (session := self.rows[device].get("normalTarget"))
            }
        scope = self.scope
        self.push_screen(
            ConfirmDialog(title, self.scoped_message(target)),
            lambda accepted: self.change(scope, mode, **fields) if accepted else None,
        )

    @work
    async def open_place(self):
        if (
            self.screen is not self.screen_stack[0]
            or not self.connected
            or self.mutating
        ):
            return
        device = self.cursor_device()
        if not device:
            return
        scope = self.scope
        try:
            detail = await self.request(scope, "details", deviceId=device)
        except (OSError, ValueError) as error:
            if scope == self.scope:
                self.notice(str(error), RED)
            return
        if (
            scope == self.scope
            and self.screen is self.screen_stack[0]
            and self.cursor_device() == device
        ):
            self.push_screen(
                PlaceDialog(
                    detail, scope.exam_id, self.owner, manual=self.manual_placement
                ),
                lambda action: self.place_action(scope, detail, action),
            )

    def place_action(self, scope, detail, action):
        if action is None or scope != self.scope:
            return
        if action == "details":
            if not self.manual_placement:
                last_exit = visible_guest_exit(detail)
                submitted = visible_submission(detail)
                is_lti = detail.get("sessionStudentSource") == "lti"
                guest_ready = detail["guestReady"] and is_lti
                device = detail["device"]
                detail = {
                    **detail,
                    "student": None,
                    "sessionStudent": place_student(detail),
                    "sessionStudentSource": "lti" if is_lti else None,
                    "guestReady": guest_ready,
                    "device": {
                        **device,
                        "readiness": {**device["readiness"], "guestReady": guest_ready},
                    },
                    "lastGuestExit": last_exit,
                    "canSubmitAfterExit": bool(
                        last_exit and detail["canSubmitAfterExit"]
                    ),
                    "submitted": submitted,
                    "submission": detail["submission"] if submitted else None,
                    "submissionSource": detail.get("submissionSource")
                    if submitted
                    else None,
                    "normalTarget": detail["normalTarget"] if submitted else None,
                    "canReturnToNormal": detail["canReturnToNormal"]
                    and (submitted or detail["normalTarget"] is None),
                }
            self.push_screen(
                MessageDialog(
                    "Технический отчёт",
                    json.dumps(visible_report(detail), ensure_ascii=False, indent=2),
                )
            )
            return
        device = detail["deviceId"]
        device_label = place_label(detail)
        fields = {"deviceId": device}
        if action == "bind" and self.manual_placement:
            self.push_screen(
                ConfirmDialog(
                    "Назначить студента",
                    self.scoped_message(f"Рабочее место {device_label}"),
                    prompt="Фамилия Имя",
                    value=detail["student"] or "",
                ),
                lambda answer: (
                    self.change(scope, "bind", **fields, student=answer)
                    if answer
                    else None
                ),
            )
            return
        if action == "move" and self.manual_placement:
            self.push_screen(
                ConfirmDialog(
                    "Пересадить студента",
                    self.scoped_message(f"{detail['student']} — {device_label}"),
                    prompt="Номер нового ПК",
                ),
                lambda answer: (
                    self.change(scope, "move", **fields, destination=answer)
                    if answer
                    else None
                ),
            )
            return
        if action == "recover-normal":
            if not self.owner or not detail.get("canRecoverNormal"):
                return
            fields["revision"] = detail["device"]["assignment"]["revision"]
            title = "Восстановить обычный режим"
            question = (
                f"{device_label} · отменить участие ПК в этом экзамене?\n"
                "ПК вернётся в обычный режим после выхода Guest. Для повторной попытки нужен новый экзамен."
            )
        elif action == "dismiss-alert":
            if not self.owner:
                return
            alert = next(
                (
                    alert
                    for alert in detail["alerts"]
                    if alert["current"] and alert["status"] in ("received", "shown")
                ),
                None,
            )
            if not alert:
                self.notice("На этом ПК нет актуальной тревоги", YELLOW)
                return
            target = {key: alert[key] for key in (*SESSION_FIELDS, "alertId")}
            fields["target"] = target
            action = "dismiss"
            title = "Снять текущую тревогу"
            question = f"{device_label} · {alert_label(alert)}\nТекущий Guest · событие {alert['alertId']}"
        elif action in ("guest", "submit"):
            guest = detail["guestObservation"]
            exited = (
                action == "submit"
                and detail.get("canSubmitAfterExit")
                and visible_guest_exit(detail, manual=self.manual_placement)
            )
            student = place_student(detail, manual=self.manual_placement)
            if exited:
                session = exited
                name = session["student"]
            elif guest and guest["state"] == "present" and student:
                session = guest
                name = student
            else:
                self.notice("Требуется подтверждённый сеанс Guest", YELLOW)
                return
            fields["target"] = {key: session[key] for key in SESSION_FIELDS}
            place = f"{name} — {device_label}"
            if action == "guest":
                title = "Подтвердить место и текущий Guest"
                question = f"{place}\nМесто сверено, контрольное чтение запрещено, проект доступен, Wazuh готов?"
                fields["checks"] = ["file", "project", "wazuh"]
            else:
                title = "Отметить сверку сдачи"
                state = "Guest вышел." if exited else "Guest открыт."
                question = (
                    f"{place}\n{state} Вы сверили сдачу этого студента в PrairieLearn?"
                )
        else:
            return
        self.push_screen(
            ConfirmDialog(title, self.scoped_message(question)),
            lambda accepted: self.change(scope, action, **fields) if accepted else None,
        )

    @work
    async def change(self, scope, action, **fields):
        if scope != self.scope:
            return
        if not self.connected or self.mutating:
            self.notice(
                "Подождите восстановления связи или окончания текущего действия", YELLOW
            )
            return
        self.mutating = True
        self.update_selection()
        self.notice("Контроллер принимает действие…", YELLOW)
        try:
            result = await self.request(scope, action, **fields)
        except (OSError, ValueError) as error:
            self.notice(str(error), RED)
            self.push_screen(MessageDialog("Действие не подтверждено", str(error)))
        else:
            if action == "exam" and scope.exam_id == SELECTED_SCOPE:
                self.scope = scope = ExamScope(result["selectedId"], scope.generation + 1)
                result = result["results"]
            if action in ("exam", "normal"):
                group = GroupDialog(
                    action,
                    result,
                    scope.exam_id,
                    owner=self.owner,
                    manual=self.manual_placement,
                    labels={
                        device: place_label(row) for device, row in self.rows.items()
                    },
                )
                self.active_group = group
                await self.push_screen(group, self.close_group)
                group.update_reports({})
            notes = {
                "bind": "Студент назначен",
                "move": "Студент пересажен",
                "guest": "Текущий Guest подтверждён",
                "submit": "Отметка о сверке в PrairieLearn записана.",
                "dismiss": "Снятие запрошено. Ожидается подтверждение ПК.",
                "recover-normal": "Обычный режим назначен. Ожидается подтверждение ПК.",
            }
            self.notice(
                notes.get(action, "Результаты назначения обновляются по отчётам ПК"),
                CYAN,
            )
        finally:
            self.mutating = False
            self.update_selection()
            self.reload()

    def close_group(self, _):
        self.active_group = None

    def action_exam_window(self, action):
        if self.selected_mode and (action == "start-exam" or self.scope.exam_id == SELECTED_SCOPE):
            return
        if (
            self.screen is not self.screen_stack[0]
            or not self.connected
            or self.mutating
        ):
            return
        scope = self.scope
        title = (
            "Начать экзамен на 200 минут"
            if action == "start-exam"
            else "Завершить допуск"
        )
        text = (
            "Общий конец отсчитывается сейчас. Готовые ПК подключатся автоматически после выхода всех пользователей, включая поздние. После перезагрузки назначьте ПК повторно явно."
            if action == "start-exam"
            else "Новые назначения и входы через LTI будут закрыты. Открытые работы продолжаются."
        )
        self.push_screen(
            ConfirmDialog(title, self.scoped_message(text)),
            lambda accepted: self.change(scope, action) if accepted else None,
        )

    def on_button_pressed(self, event):
        action = event.button.id
        if action == "exam-ready":
            if self.selected_mode:
                return
            if not self.exam_window or self.exam_window["state"] == "not-started":
                self.action_exam_window("start-exam")
                return
            scope = self.scope
            self.push_screen(
                ConfirmDialog(
                    "Назначить экзамен группе",
                    self.scoped_message(
                        "Все активные готовые ПК после подтверждённого выхода всех пользователей."
                    ),
                ),
                lambda accepted: (
                    self.change(scope, "exam", devices="*") if accepted else None
                ),
            )
        elif action == "mark":
            self.action_toggle_mark()
        elif action == "mark-exam":
            self.action_mark_exam()
        elif action in ("exam", "normal"):
            self.action_group(action)
        elif action == "actions":
            self.open_place()
        elif action == "help":
            self.action_help()
        elif action == "switch-exam":
            self.action_switch_exam()
