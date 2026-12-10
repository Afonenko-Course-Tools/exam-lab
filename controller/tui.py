"""Команда запуска панели преподавателя ExamLab."""

from pathlib import Path
import sys

# Отдельные зависимости Textual в серверной поставке.
dependencies = Path(__file__).with_name("tui-deps")
if dependencies.is_dir():
    sys.path.insert(0, str(dependencies))

from exam_tui.cli import main

if __name__ == "__main__":
    main()
