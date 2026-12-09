"""Полная сборка графа файлов из временной Git-ревизии, без настоящих MSI."""

import base64
from contextlib import redirect_stdout
import hashlib
from io import BytesIO, StringIO
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]


class BuildCLITest(unittest.TestCase):
    def test_revision_build_and_publication_paths(self):
        module = runpy.run_path(str(ROOT / "scripts/build-windows-release.py"))
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            repository = work / "source"
            repository.mkdir()
            for name in ("setup", "windows"):
                shutil.copytree(ROOT / name, repository / name)
            manifest = repository / "vm/proxmox/windows-release-tools.tsv"
            manifest.parent.mkdir(parents=True)
            shutil.copyfile(ROOT / "vm/proxmox/windows-release-tools.tsv", manifest)
            for args in (
                ["init", "-q"],
                ["add", "."],
                [
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=fixture@example.invalid",
                    "commit",
                    "-qm",
                    "Modular source fixture",
                ],
            ):
                subprocess.run(
                    ["git", "-C", str(repository), *args],
                    check=True,
                    capture_output=True,
                )
            revision = subprocess.check_output(
                ["git", "-C", str(repository), "rev-parse", "HEAD"], text=True
            ).strip()
            tools = work / "tools"
            tools.mkdir()
            names = [
                line.split("\t")[0]
                for line in manifest.read_text().splitlines()
                if line and not line.startswith("#")
            ]
            for name in names:
                path = tools / name
                if path.suffix == ".zip":
                    with ZipFile(path, "w") as archive:
                        archive.writestr("fixture.txt", b"not a real installer")
                else:
                    path.write_bytes(b"not a real installer")
            header = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
            public = work / "operator.pub"
            public.write_text(
                "ssh-ed25519 " + base64.b64encode(header + bytes(32)).decode() + "\n"
            )
            output = work / "release"
            launcher = work / "Start-ExamLab.cmd"
            check_launcher = work / "Check-ExamLab.cmd"
            arguments = [
                "build-windows-release.py",
                "--output",
                str(output),
                "--launcher",
                str(launcher),
                "--check-launcher",
                str(check_launcher),
                "--check-script-base-url",
                "http://10.135.250.231/c-release",
                "--controller-ca",
                str(work / "fixture.der"),
                "--tools-dir",
                str(tools),
                "--recovery-ssh-key",
                str(public),
                "--revision",
                revision,
            ]
            globals_ = module["main"].__globals__
            substitutions = {
                "ROOT": repository,
                "read_root": lambda _: b"not a real CA",
            }
            for symbol in ("PWSH", "WINDIRSTAT", "EDGE"):
                name = globals_[symbol + "_MSI"]
                substitutions[symbol + "_SHA256"] = hashlib.sha256(
                    (tools / name).read_bytes()
                ).hexdigest()
            with (
                patch.dict(globals_, substitutions),
                patch("sys.argv", arguments),
                redirect_stdout(StringIO()),
            ):
                module["main"]()
            zipped = output / f"exam-lab-{revision}.zip"
            entry = output / f"exam-lab-{revision}.ps1"
            digest = hashlib.sha256(zipped.read_bytes()).hexdigest()
            self.assertIn(digest, entry.read_text(encoding="utf-8-sig"))
            self.assertLess(entry.stat().st_size, 6000)
            start = launcher.read_text(encoding="utf-8-sig")
            encoded = "".join(
                re.findall(r"^rem EXAMLAB_BOOTSTRAP:([A-Za-z0-9+/=]+)$", start, re.M)
            )
            early_zip = base64.b64decode(encoded)
            self.assertIn(hashlib.sha256(early_zip).hexdigest(), start)
            with ZipFile(BytesIO(early_zip)) as archive:
                native = archive.read("setup/Start-ExamLab.Native.ps1").decode(
                    "utf-8-sig"
                )
                self.assertIn(hashlib.sha256(entry.read_bytes()).hexdigest(), native)
                self.assertIn(digest, native)
            with ZipFile(zipped) as archive:
                self.assertIsNone(archive.testzip())
                self.assertIn("setup/installed-dependencies.txt", archive.namelist())
                self.assertIn("windows/runtime/modules/Mode.ps1", archive.namelist())
                self.assertNotIn(
                    "function Set-ExamLabMode",
                    archive.read("windows/ExamLab.psm1").decode("utf-8-sig"),
                )
            # Проверяет настоящий Python-helper публикации; сеть/сервисы не вызываются.
            result = subprocess.run(
                [
                    "python3",
                    str(
                        ROOT
                        / "vm/proxmox/publication/python/check_bootstrap_payload.py"
                    ),
                    str(launcher),
                    str(check_launcher),
                ],
                check=True,
                text=True,
                capture_output=True,
            )
            self.assertEqual(str(work / f"check-{revision}.ps1"), result.stdout.strip())
            subprocess.run(
                [
                    "python3",
                    str(ROOT / "vm/proxmox/publication/python/check_release_tools.py"),
                    str(zipped),
                    str(entry),
                    str(tools),
                    str(manifest),
                ],
                check=True,
                capture_output=True,
            )
            damaged = tools / names[0]
            intact = damaged.read_bytes()
            damaged.write_bytes(intact + b"changed tool fixture")
            rejected = subprocess.run(
                [
                    "python3",
                    str(ROOT / "vm/proxmox/publication/python/check_release_tools.py"),
                    str(zipped),
                    str(entry),
                    str(tools),
                    str(manifest),
                ],
                capture_output=True,
            )
            self.assertNotEqual(0, rejected.returncode)
            damaged.write_bytes(intact)
            original = {path.name: path.read_bytes() for path in output.iterdir()}
            # Рабочее дерево не влияет на выбранную Git-ревизию.
            (repository / "windows/runtime/modules/Mode.ps1").write_text(
                "throw 'uncommitted fixture'\n"
            )
            with (
                patch.dict(globals_, substitutions),
                patch("sys.argv", arguments),
                redirect_stdout(StringIO()),
            ):
                module["main"]()
            self.assertEqual(
                original, {path.name: path.read_bytes() for path in output.iterdir()}
            )
