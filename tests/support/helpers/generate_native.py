"""Создаёт отдельные файлы раннего этапа для проверки AST без Windows API."""

from pathlib import Path
import re
import sys

root = Path(sys.argv[1])
sys.path.insert(0, str(root / "scripts"))
from windows_release.sources import collect_sources
from windows_release.builder import render_files

files = collect_sources(
    ["setup/bootstrap/Start-ExamLab.Native.ps1.in"],
    lambda name: (root / name).read_bytes(),
)
substitutions = {
    key: "0"
    for data in files.values()
    for key in re.findall(r"@([A-Z][A-Z0-9_]*)@", data.decode("utf-8-sig"))
}
files = render_files(files, substitutions)
destination = Path(sys.argv[2])
for name, data in files.items():
    target = destination.parent / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
# TestSourceTools просматривает фактические dot-source зависимости этого входа.
destination.write_bytes(files["setup/Start-ExamLab.Native.ps1.in"])
# Корневой файл в тесте должен оставаться рядом с зависимостями setup/*.
for name, data in files.items():
    if name.startswith("setup/"):
        target = destination.parent / name.removeprefix("setup/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
