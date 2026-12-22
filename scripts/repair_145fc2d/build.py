"""Адресное обновление проверенной поставки 145fc2d без изменения остальных модулей."""

import argparse
import json
import re
import shutil
import subprocess
import tempfile
from io import BytesIO
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

import repack_bootstrap as boot

HERE = Path(__file__).resolve().parent
OLD = boot.OLD
ZIP_PIN = "6d0adbbdd528658c89b173b6237dd0de2bd27311b1ad12c88c879973651480da"
ENTRY_PIN = "a07119e35ba909d44188612edf367a99056bebbe623e3d68978788f85499db34"
INSTALL = "setup/Install-FromHttps.ps1"
ENTRY = "setup/bootstrap/Start-ExamLab.ps1.in"
NATIVE = "setup/bootstrap/Start-ExamLab.Native.ps1.in"
BUNDLE = {
    "setup/installer/modules/Verify.ps1": "setup/installer/modules/Verify.ps1",
    "setup/software/modules/Plan.ps1": "setup/software/modules/Plan.ps1",
    "windows/alert/ExamLabAlert.ps1": "windows/alert/ExamLabAlert.ps1",
    "setup/installer/modules/Alert.ps1": "setup/installer/modules/Alert.ps1",
    INSTALL: "setup/installer/Install-FromHttps.ps1.in",
    "setup/Prepare-ExamLab.ps1": "setup/software/Prepare-ExamLab.ps1",
    **{
        f"setup/installer/modules/{name}.ps1": f"setup/installer/modules/{name}.ps1"
        for name in ("Diagnostics", "Packages", "Policies")
    },
    "setup/software/modules/Verify.ps1": "setup/software/modules/Verify.ps1",
    "windows/runtime/modules/Preparation.ps1": "windows/runtime/modules/Preparation.ps1",
}


def pinned(path, expected):
    data = path.read_bytes()
    if boot.digest(data) != expected:
        raise ValueError(f"Исходный файл изменён: {path.name}")
    return data


def prepare(base, tree):
    release = base / "exam-lab-release"
    archive = pinned(release / f"exam-lab-{OLD}.zip", ZIP_PIN)
    entry = pinned(release / f"exam-lab-{OLD}.ps1", ENTRY_PIN)
    launchers = base / "exam-lab-bootstrap"
    originals = {n: pinned(launchers / n, pin) for n, pin in boot.PINS.items()}
    start = originals[boot.START]
    payload, _ = boot.unpack(start)
    with ZipFile(BytesIO(archive)) as z:
        files = {name: z.read(name) for name in z.namelist()}

    def write(path, data):
        target = tree / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    for name, path in BUNDLE.items():
        write(path, files[name])
    write(ENTRY, entry)
    upgrade = "setup/maintenance/modules/Upgrade.ps1"
    write(upgrade, files[upgrade])
    for name, data in payload.items():
        if name.startswith("setup/bootstrap/modules/"):
            write(name, data)
    # Восстанавливаем параметры генерации CMD и ветвь UAC обеих точек входа.
    native = boot.replace_once(
        payload[boot.NATIVE].decode(),
        "if (-not $false) { $arguments",
        "if (-not @CHECK_ONLY@) { $arguments",
    )
    write(NATIVE, native.encode())
    cmd = start.decode().replace("\r\n", "\n").split("\nrem EXAMLAB_BOOTSTRAP:", 1)[0]
    cmd = (
        cmd[: cmd.index('set "EXAMLAB_ARG1=')]
        + "@BOOTSTRAP_ARGUMENTS@\n"
        + cmd[cmd.index('set "NATIVE=') :]
    )
    write(
        "setup/launchers/Start-ExamLab.cmd",
        (cmd + "@BOOTSTRAP_PAYLOAD@\n\n:NativePowerShell\n@NATIVE_SCRIPT@\n").encode(),
    )
    subprocess.run(
        ["git", "apply", "--whitespace=error", HERE / "repair-145fc2d.patch"],
        cwd=tree,
        check=True,
    )
    subprocess.run(
        ["git", "apply", "--whitespace=error", HERE / "repeat-apply.patch"],
        cwd=tree,
        check=True,
    )
    module = "setup/installer/modules/IdeaSide.ps1"
    files[module] = (HERE / "IdeaSide.ps1").read_bytes()
    write(module, files[module])
    return files


def test(tree, files):
    # При чтении AST учитываем относительные пути собранного Prepare-ExamLab.ps1.
    support = tree / "tests/support"
    support.mkdir()
    shutil.copyfile(
        HERE.parents[1] / "tests/support/SourceTools.psm1", support / "SourceTools.psm1"
    )
    shutil.copy(
        tree / BUNDLE["setup/Prepare-ExamLab.ps1"], tree / "setup/Prepare-ExamLab.ps1"
    )
    for name, data in files.items():
        if (
            name.startswith((
                "setup/software/modules/", "windows/shared/native/", "windows/alert/",
                "windows/accounts/native/", "windows/ExamLab.LocalAccounts.ps1",
            ))
            and name not in BUNDLE
        ):
            path = tree / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    workers = tree / "tests/windows/bootstrap"
    workers.mkdir()
    shutil.copy(HERE / "worker-encoding-logic.ps1", workers)
    shutil.copy(HERE / "alert-lifecycle-logic.ps1", tree / "tests/windows/installation")
    shutil.copy(HERE / "repeat-apply-logic.ps1", tree / "tests/windows/installation")
    tests = sorted((tree / "tests/windows").glob("*/*-logic.ps1"))
    if len(tests) != 6:
        raise RuntimeError("Неполный набор тестов")
    for path in tests:
        subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-File", path],
            cwd=tree,
            check=True,
        )


def build(base, output, revision):
    if not re.fullmatch("[0-9a-f]{40}", revision) or revision == OLD:
        raise ValueError("Нужна новая полная ревизия Git")
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp)
        files = prepare(base, tree)
        test(tree, files)
        for name, path in BUNDLE.items():
            files[name] = (tree / path).read_bytes()
        if files[INSTALL].count(OLD.encode()) != 4:
            raise ValueError("Неожиданные ссылки на выпуск")
        files[INSTALL] = files[INSTALL].replace(OLD.encode(), revision.encode())
        output.mkdir(parents=True, exist_ok=False)
        archive = output / f"exam-lab-{revision}.zip"
        with ZipFile(archive, "w") as z:
            for name, data in sorted(files.items()):
                if OLD.encode() in data:
                    raise ValueError(f"Осталась старая ревизия в {name}")
                z.writestr(ZipInfo(name), data, ZIP_DEFLATED)
        entry = boot.replace_once((tree / ENTRY).read_text(), OLD, revision)
        entry = boot.replace_once(entry, ZIP_PIN, boot.digest(archive.read_bytes()))
        archive.with_suffix(".ps1").write_bytes(entry.encode())
        boot.build(revision, output, base / "exam-lab-bootstrap", tree)
        hashes = {
            p.name: boot.digest(p.read_bytes())
            for p in sorted(output.rglob("*"))
            if p.is_file()
        }
        if len(hashes) != 5:
            raise ValueError("Ожидалось пять файлов")
        manifest = {"revision": revision, "previous": OLD, "hashes": hashes}
        (output / "hashes.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("revision")
    args = parser.parse_args()
    build(args.base.resolve(), args.output.resolve(), args.revision)
