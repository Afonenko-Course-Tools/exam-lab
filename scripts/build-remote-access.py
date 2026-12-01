#!/usr/bin/env python3
import argparse
from hashlib import sha256
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description="Собрать CMD для диагностики ExamLab по WinRM.")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    setup = Path(__file__).resolve().parent.parent / "setup"
    parts = [
        (setup / "Open-ExamLabDiagnostics.cmd.in").read_text(encoding="utf-8-sig").rstrip(),
        ":WinRMHelper",
        (setup / "Prepare-ExamLabWinRM.ps1").read_text(encoding="utf-8-sig").rstrip(),
        ":DiagnosticHelper",
        (setup / "Set-ExamLabDiagnosticAccess.ps1").read_text(encoding="utf-8-sig").rstrip(),
    ]
    launcher = ("\r\n".join("\n".join(parts).splitlines()) + "\r\n").encode("utf-8")
    args.output.write_bytes(launcher)
    print(f"{sha256(launcher).hexdigest()}  {args.output}")


if __name__ == "__main__":
    main()
