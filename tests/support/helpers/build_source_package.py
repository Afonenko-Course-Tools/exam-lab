"""Готовит настоящий модульный комплект для переносимых тестов Import-Module."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts"))
from windows_release.sources import collect_sources


def main():
    destination = Path(sys.argv[1])
    paths = [
        "windows/accounts/ExamLab.LocalAccounts.ps1",
        "windows/accounts/ExamLab.AutoLogon.ps1",
        "windows/controller/ExamLab.Controller.psm1",
        "windows/policies/usb/ExamLab.Usb.psm1",
        "windows/policies/network/ExamNetwork.psm1",
        "windows/runtime/ExamLab.psm1",
        "windows/trace/ExamLab.FileTrace.ps1",
    ]
    for name, data in collect_sources(
        paths, lambda name: (ROOT / name).read_bytes()
    ).items():
        target = destination / name.removeprefix("windows/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


if __name__ == "__main__":
    main()
