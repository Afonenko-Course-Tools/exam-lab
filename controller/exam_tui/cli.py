"""Параметры запуска панели преподавателя."""

import argparse
import sys
from exam_tui.ui.app import ExamTUI
from exam_tui.presentation.labels import FILE_TRACE_ID, FILE_TRACE_PREFIX, SELECTED_SCOPE


def main():
    parser = argparse.ArgumentParser(description="Рабочие места экзамена")
    parser.add_argument("--socket", required=True)
    parser.add_argument("--exam", default=SELECTED_SCOPE, help="Открыть ранее настроенный экзамен")
    parser.add_argument(
        "--file-trace-exam",
        help="Дополнительный экзамен с записью файлов для владельца",
    )
    parser.add_argument(
        "--manual-pilot",
        action="store_true",
        help="Ручная рассадка для сопровождаемой пробы владельца",
    )
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    if args.manual_pilot and args.exam == SELECTED_SCOPE:
        parser.error("Для ручной пробы укажите --exam")
    if args.exam.startswith(FILE_TRACE_PREFIX):
        parser.error(
            "Укажите обычный идентификатор в --exam, а file-trace-* передайте через --file-trace-exam"
        )
    if args.file_trace_exam is not None and not FILE_TRACE_ID.fullmatch(
        args.file_trace_exam
    ):
        parser.error("--file-trace-exam требует идентификатор вида file-trace-20261124")
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        parser.exit(
            1, "Для панели нужен терминал. При подключении по SSH используйте -t.\n"
        )
    ExamTUI(args).run()
