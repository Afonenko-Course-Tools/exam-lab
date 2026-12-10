#!/usr/bin/env python3
"""Собирает одностраничный CMD с ZIP отдельных скриптов временной диагностики."""

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from windows_release.builder import fill_template, payload, sha256, zip_sources
from windows_release.sources import collect_sources

ROOT = Path(__file__).resolve().parents[1]


def build_launcher():
    def read(name):
        return (ROOT / name).read_bytes()

    files = collect_sources(
        ["setup/remote/diagnostics/Open-ExamLabDiagnostics.ps1"], read
    )
    archive = zip_sources(files)
    loader = fill_template(
        read("setup/bootstrap/Expand-Embedded.ps1.in").decode("utf-8-sig"),
        {
            "REVISION": sha256(archive),
            "BOOTSTRAP_ZIP_SHA256": sha256(archive),
            "BOOTSTRAP_ENTRY": "setup/remote/diagnostics/Open-ExamLabDiagnostics.ps1",
        },
    )
    template = read("setup/remote/diagnostics/Open-ExamLabDiagnostics.cmd.in").decode(
        "utf-8-sig"
    )
    rendered = fill_template(
        template,
        {"BOOTSTRAP_PAYLOAD": payload("BOOTSTRAP", archive), "NATIVE_SCRIPT": loader},
    )
    return rendered.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    launcher = build_launcher()
    args.output.write_bytes(launcher)
    print(f"{sha256(launcher)}  {args.output}")


if __name__ == "__main__":
    main()
