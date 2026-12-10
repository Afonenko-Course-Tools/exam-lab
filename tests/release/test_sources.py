"""Проверки путей, отдельных файлов и вычисляемых SHA-256 поставки."""

import base64
import hashlib
from io import BytesIO
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import subprocess
import tempfile
import unittest
from zipfile import ZipFile

from windows_release.builder import (
    build_bootstrap,
    build_check_script,
    prepare_bundle,
    zip_sources,
)
from windows_release.layout import SOURCE_LOCATIONS
from windows_release.sources import (
    REFERENCE,
    account_source_hash,
    collect_sources,
    prepare_source,
    source_path,
)

ROOT = Path(__file__).resolve().parents[2]


def read(name):
    return (ROOT / name).read_bytes()


def bundle():
    paths = [name for name in SOURCE_LOCATIONS if name.endswith((".ps1", ".psm1"))]
    paths += [
        "setup/Install-FromHttps.ps1.in",
        "windows/alert/ExamLabAlert.ps1",
        "windows/alert/Show-ExamLabAlert.ps1",
        "windows/alert/Test-ExamLabFileReadAudit.ps1",
        "windows/alert/Wait-ExamLabFileRead.ps1",
        "windows/trace/Export-ExamLabFileTrace.ps1",
        "windows/trace/windows-fileio-light.ps1",
        "windows/lti/ExamLab.LtiCertificate.ps1",
        "windows/lti/ExamLab.LtiClient.ps1",
        "windows/lti/Wait-ExamLabLtiCertificate.ps1",
    ]
    return prepare_bundle(
        paths,
        read,
        {
            "REVISION": "a" * 40,
            "CONTROLLER_URL": "https://controller.test/exam/v1/poll",
            "ENROLLMENT_URL": "https://controller.test/install/enroll",
            "TOOLS_SHA256": "@{}",
            "MOODLE_ACTIVITY_URL": "",
        },
    )


def bootstrap_substitutions():
    files = collect_sources(
        [
            "setup/Start-ExamLab.Native.ps1.in",
            "setup/Prepare-ExamLab.ps1",
            "setup/ExamLabInventory.ps1",
        ],
        read,
    )
    values = {
        key: "0"
        for data in files.values()
        for key in re.findall(r"@([A-Z][A-Z0-9_]*)@", data.decode("utf-8-sig"))
    }
    values.update(
        REVISION="a" * 40,
        CONTROLLER_CA_BASE64=base64.b64encode(b"fixture").decode(),
        BOOTSTRAP_TOOLS="@()",
        EDGE_REQUIRED="$false",
    )
    return values


class SourceLayoutTest(unittest.TestCase):
    def test_delivery_aliases_have_one_existing_source(self):
        self.assertEqual(len(SOURCE_LOCATIONS), len(set(SOURCE_LOCATIONS.values())))
        for destination, source in SOURCE_LOCATIONS.items():
            with self.subTest(destination=destination):
                self.assertTrue((ROOT / source).is_file(), source)

    def test_canonical_source_and_delivery_alias_prepare_identically(self):
        for destination, source in SOURCE_LOCATIONS.items():
            with self.subTest(source=source):
                self.assertEqual(
                    prepare_source(destination, read), prepare_source(source, read)
                )

    def test_external_source_paths_are_refused(self):
        for name in (
            "../outside",
            "/etc/passwd",
            "a/../../outside",
            "..",
            "C:/outside",
            ".",
            "",
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                source_path(name)

    def test_include_cycles_are_refused(self):
        files = {
            "a.ps1": b". (Join-Path $PSScriptRoot 'b.ps1')",
            "b.ps1": b". (Join-Path $PSScriptRoot 'a.ps1')",
        }
        with self.assertRaisesRegex(ValueError, "Цикл локальных зависимостей"):
            collect_sources(["a.ps1"], files.__getitem__)

    def test_references_without_parentheses_are_rebased(self):
        text = prepare_source(
            "setup/agents/wazuh/Install-ExamLabWazuh.ps1", read
        ).decode("utf-8-sig")
        self.assertIn(
            "else { Join-Path $PSScriptRoot '../windows/ExamLab.LocalAccounts.ps1' }",
            text,
        )
        self.assertNotIn("../../../windows/accounts", text)

    def test_all_literal_source_dependencies_exist(self):
        paths = [
            str(path.relative_to(ROOT))
            for base in ("windows", "setup")
            for path in (ROOT / base).rglob("*")
            if path.is_file() and path.name.endswith((".ps1", ".psm1", ".ps1.in"))
        ]
        # Все зависимости просматриваются из фактической исходной директории.
        collect_sources(paths, read)

    def test_bundle_references_are_closed(self):
        files = bundle()
        for name, data in files.items():
            if not name.endswith((".ps1", ".psm1", ".ps1.in")):
                continue
            for reference in REFERENCE.finditer(data.decode("utf-8-sig")):
                dependency = posixpath.normpath(
                    str(PurePosixPath(name).parent / reference["name"])
                )
                with self.subTest(file=name, dependency=dependency):
                    self.assertIn(dependency, files)

    def test_libraries_remain_separate(self):
        files = bundle()
        main = files["windows/ExamLab.psm1"].decode("utf-8-sig")
        self.assertIn("runtime/modules/Mode.ps1", main)
        self.assertNotIn("function Set-ExamLabMode", main)
        self.assertIn(
            b"function Set-ExamLabMode", files["windows/runtime/modules/Mode.ps1"]
        )
        self.assertIn("setup/maintenance/modules/Journal.ps1", files)
        self.assertIn("windows/controller/native/ExamLabConsoleLogon.cs", files)

    def test_installed_dependencies_have_unique_existing_destinations(self):
        files = bundle()
        dependencies = files["setup/installed-dependencies.txt"].decode().splitlines()
        installed = [name.split("/", 1)[1] for name in dependencies]
        self.assertEqual(len(installed), len(set(installed)))
        for name in dependencies:
            self.assertIn(name, files)
        for required in (
            "runtime/modules/Mode.ps1",
            "maintenance/modules/PrivatePaths.ps1",
            "remote/ssh/modules/Preparation.ps1",
            "accounts/native/ExamLabLocalGroup.cs",
        ):
            self.assertIn(required, installed)
        self.assertFalse(
            any("bootstrap/" in name or "software/" in name for name in dependencies)
        )

    def test_installed_script_references_are_closed(self):
        files = bundle()
        installed = {
            name.removeprefix("windows/"): data
            for name, data in files.items()
            if name.startswith("windows/") and len(PurePosixPath(name).parts) == 2
        }
        for name in (
            "ExamLabMaintenance.ps1",
            "ExamLabMaintenance.Core.ps1",
            "ExamLabRootTrust.ps1",
            "Prepare-ExamLabOpenSSH.ps1",
        ):
            installed[name] = files["setup/" + name]
        for name in files["setup/installed-dependencies.txt"].decode().splitlines():
            installed[name.split("/", 1)[1]] = files[name]
        for name, data in installed.items():
            if not name.endswith((".ps1", ".psm1")):
                continue
            for reference in REFERENCE.finditer(data.decode("utf-8-sig")):
                target = posixpath.normpath(
                    str(PurePosixPath(name).parent / reference["name"])
                )
                with self.subTest(script=name, dependency=target):
                    self.assertIn(target, installed)

    def test_pins_are_computed_from_delivered_accounts(self):
        files = bundle()
        expected = account_source_hash(files["windows/ExamLab.LocalAccounts.ps1"])
        for name in (
            "windows/ExamLab.psm1",
            "windows/ExamNetwork.psm1",
            "windows/ExamLab.Usb.psm1",
            "windows/alert/ExamLabAlert.ps1",
            "setup/ExamLabMaintenance.ps1",
        ):
            with self.subTest(file=name):
                self.assertIn("'" + expected + "'", files[name].decode("utf-8-sig"))
        self.assertNotIn(
            expected, read("windows/runtime/ExamLab.psm1").decode("utf-8-sig")
        )

    def test_source_change_updates_every_pin(self):
        def changed(name):
            value = read(name)
            if name == "windows/accounts/ExamLab.LocalAccounts.ps1":
                value += b"\n# source fixture\n"
            return value

        before = prepare_source("windows/ExamLab.psm1", read)
        after = prepare_source("windows/ExamLab.psm1", changed)
        expected = account_source_hash(
            prepare_source("windows/ExamLab.LocalAccounts.ps1", changed)
        )
        self.assertNotEqual(before, after)
        self.assertIn(expected.encode(), after)

    def test_wazuh_manifest_hash_and_each_dependency_match(self):
        files = bundle()
        manifest = files["setup/agents/wazuh/release-files.psd1"]
        pin = hashlib.sha256(manifest).hexdigest().upper()
        runner = files["setup/Install-ExamLabWazuh.ps1"].decode("utf-8-sig")
        self.assertIn("'" + pin + "'", runner)
        pairs = re.findall(r"'([^']+)' = '([0-9A-F]{64})'", manifest.decode())
        self.assertEqual(5, len(pairs))
        for name, expected in pairs:
            source = (
                "windows/"
                if name.startswith("accounts/") or name.startswith("ExamLab.")
                else "setup/"
            ) + name
            with self.subTest(name=name):
                self.assertEqual(
                    expected, hashlib.sha256(files[source]).hexdigest().upper()
                )
        self.assertNotIn("EXAMLAB LOCAL ACCOUNTS", runner)

    def test_no_unexpanded_release_tokens(self):
        for name, data in bundle().items():
            with self.subTest(name=name):
                self.assertIsNone(re.search(rb"@[A-Z][A-Z0-9_]*@", data))

    def test_zip_is_reproducible_and_crc_valid(self):
        files = bundle()
        first = zip_sources(files)
        self.assertEqual(first, zip_sources(dict(reversed(list(files.items())))))
        with ZipFile(BytesIO(first)) as archive:
            self.assertIsNone(archive.testzip())
            self.assertEqual(set(files), set(archive.namelist()))
            self.assertEqual(len(files), len(archive.namelist()))

    def test_bootstrap_zip_is_closed_and_contains_only_early_dependencies(self):
        archive, loader = build_bootstrap(read, bootstrap_substitutions())
        self.assertIn(hashlib.sha256(archive).hexdigest(), loader)
        self.assertNotIn("function Invoke-Bootstrap", loader)
        self.assertRegex(loader, r"(?s)Add-Type -AssemblyName System\.IO\.Compression\s.*\[IO\.Compression\.ZipArchive\]")
        with ZipFile(BytesIO(archive)) as zipped:
            self.assertIsNone(zipped.testzip())
            names = zipped.namelist()
            self.assertIn("setup/Start-ExamLab.Native.ps1", names)
            self.assertIn("setup/software/modules/Platform.ps1", names)
            self.assertIn("setup/maintenance/modules/PrivatePaths.ps1", names)
            self.assertNotIn("setup/ExamLabMaintenance.Core.ps1", names)
            for name in names:
                if name.endswith((".ps1", ".psm1")):
                    for reference in REFERENCE.finditer(
                        zipped.read(name).decode("utf-8-sig")
                    ):
                        target = posixpath.normpath(
                            str(PurePosixPath(name).parent / reference["name"])
                        )
                        self.assertIn(target, names, (name, target))

    def test_check_archive_has_check_only_flag(self):
        check = build_check_script(read, bootstrap_substitutions()).decode("utf-8-sig")
        data = base64.b64decode(
            "".join(re.findall(r"# rem EXAMLAB_BOOTSTRAP:([A-Za-z0-9+/=]+)", check))
        )
        self.assertIn(hashlib.sha256(data).hexdigest(), check)
        with ZipFile(BytesIO(data)) as archive:
            self.assertIn(
                "if ($true)",
                archive.read("setup/Start-ExamLab.Native.ps1").decode("utf-8-sig"),
            )

    @unittest.skipUnless(
        shutil.which("pwsh"), "Нужен PowerShell для разбора собранных файлов"
    )
    def test_generated_powershell_syntax(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            files = bundle()
            archive, loader = build_bootstrap(read, bootstrap_substitutions())
            with ZipFile(BytesIO(archive)) as zipped:
                for name in zipped.namelist():
                    files["early/" + name] = zipped.read(name)
            files["loader.ps1"] = loader.encode("utf-8-sig")
            for name, data in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            command = """$errors=@(); Get-ChildItem -LiteralPath $args[0] -Recurse -File |
                Where-Object Extension -in '.ps1','.psm1' | ForEach-Object {
                $parseErrors=$null; [Management.Automation.Language.Parser]::ParseFile($_.FullName,[ref]$null,[ref]$parseErrors) | Out-Null
                $errors+=@($parseErrors) }; if ($errors.Count) { $errors | Out-String | Write-Error; exit 1 }"""
            script = root / "parse.ps1"
            script.write_text(command)
            subprocess.run(
                ["pwsh", "-NoLogo", "-NoProfile", "-File", str(script), str(root)],
                check=True,
                capture_output=True,
            )
