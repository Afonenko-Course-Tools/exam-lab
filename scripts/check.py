#!/usr/bin/env python3
"""Запускает переносимые проверки без изменения Windows или инфраструктуры."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--python-only", action="store_true", help="Только Python-тесты"
    )
    parser.add_argument(
        "--policy-file-editor",
        type=Path,
        help="Локальный проверенный модуль PolicyFileEditor",
    )
    args = parser.parse_args()
    environment = dict(os.environ)
    environment["PYTHONPATH"] = (
        str(ROOT / "controller") + os.pathsep + str(ROOT / "scripts")
    )
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    failures = []
    skipped = []

    def run(label, command):
        print(f"\n=== {label} ===", flush=True)
        result = subprocess.run(command, cwd=ROOT, env=environment, check=False)
        if result.returncode:
            failures.append(label)

    run(
        "Python: контроллер и архитектура",
        [
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            "tests/controller",
            "-p",
            "test_*.py",
        ],
    )
    run(
        "Python: сборка исходников",
        [
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            "tests/release",
            "-p",
            "test_*.py",
        ],
    )
    if not args.python_only:
        if not shutil.which("pwsh"):
            failures.append(
                "Не найден PowerShell 7: переносимые проверки Windows не запущены"
            )
        else:
            tests = sorted((ROOT / "tests/windows").rglob("*logic.ps1"))
            tests.append(ROOT / "tests/windows/software/prepare-software-plan.ps1")
            tests.append(ROOT / "tests/support/parse-windows.ps1")
            for test in tests:
                command = [
                    "pwsh",
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-File",
                    str(test),
                ]
                if test.name == "usb-policy-logic.ps1":
                    if not args.policy_file_editor:
                        skipped.append(
                            "USB codec: нужен локальный PolicyFileEditor (--policy-file-editor)"
                        )
                        continue
                    command.extend(
                        [
                            "-PolicyFileEditorPath",
                            str(args.policy_file_editor.resolve()),
                        ]
                    )
                run(str(test.relative_to(ROOT)), command)
        if shutil.which("pwsh"):
            with tempfile.TemporaryDirectory(prefix="examlab-check-") as temporary:
                launcher = Path(temporary) / "Open-ExamLabDiagnostics.cmd"
                run(
                    "Сборка диагностического CMD",
                    [sys.executable, "scripts/build-remote-access.py", str(launcher)],
                )
                run(
                    "Проверка диагностического CMD",
                    [
                        "pwsh",
                        "-NoProfile",
                        "-File",
                        "tests/windows/remote/remote-access-launcher.ps1",
                        "-LauncherPath",
                        str(launcher),
                    ],
                )
        if shutil.which("bash"):
            for script in sorted(
                [*(ROOT / "scripts").rglob("*.sh"), *(ROOT / "vm").rglob("*.sh")]
            ):
                run(
                    str(script.relative_to(ROOT)) + ": синтаксис Bash",
                    ["bash", "-n", str(script)],
                )
        else:
            skipped.append("Не найден bash: проверка shell-сценариев не запущена")
        if shutil.which("javac"):
            with tempfile.TemporaryDirectory(prefix="examlab-java-") as temporary:
                for probe in sorted((ROOT / "tests/probes/java").glob("*.java")):
                    run(
                        str(probe.relative_to(ROOT)) + ": компиляция Java",
                        ["javac", "-d", temporary, str(probe)],
                    )
        else:
            skipped.append("Не найден javac: компиляция Java-проб не запущена")
        for test in sorted((ROOT / "tests/integration").rglob("*logic.py")):
            run(str(test.relative_to(ROOT)), [sys.executable, str(test)])
        if shutil.which("nginx"):
            test = ROOT / "tests/integration/nginx/nginx-client-config-syntax.py"
            run(str(test.relative_to(ROOT)), [sys.executable, str(test)])
        else:
            skipped.append("Не найден nginx: проверка конфигурации не запущена")
        skipped.append(
            "Сетевая проба nginx в отдельном namespace запускается отдельно; Windows/VM/физические устройства не испытывались"
        )
    print(
        "\nИтог:",
        "ЕСТЬ ОШИБКИ" if failures else "все запущенные проверки пройдены",
        flush=True,
    )
    for message in failures:
        print("FAIL:", message)
    for message in skipped:
        print("SKIP:", message)
    return bool(failures)


if __name__ == "__main__":
    raise SystemExit(main())
