"""Обновление двух проверенных носителей ExamLab без ключей и привязок сервера в Git."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from repack_bootstrap import CHECK, NATIVE, START, digest, render_payload, replace_once, unpack

HERE = Path(__file__).resolve().parent
OLD = "88c90d4d905e806c09acb48a0391ab53c38e2923"
SCRIPT = f"check-{OLD}.ps1"
ENTRY = f"exam-lab-{OLD}.ps1"
BUNDLE = f"exam-lab-{OLD}.zip"
PINS = {
    CHECK: "1ac6f0aca1a7d1bf6701f525a405502574e5bf1026e680cd5544929a9d116118",
    START: "bd62da09ce625921a202cb8870db60c78fbc57073d1926d50fc568f9ecd52409",
    SCRIPT: "039f345f02ebb54d2267e485789a133f29168580fbb4c330d2f39abc205016ec",
    ENTRY: "497d1eb210584e13e301195859e95d74d5d9378538c4bb99c902b0ccb969b83c",
    BUNDLE: "9ceb37e2e23f28b20e3a7b65f5ce3ed1c79a3c2265ea296203f58eb86ddcfa67",
}
CAB = "OpenSSH-Server-19041-amd64.cab"
PIN = "7ffe2768a7f61a883bff825f82c729a6cbb077434687905f728d34630044e599"
SIZE = 1290075


def checked(base):
    old = {}
    for name, pin in PINS.items():
        path = base if name in (ENTRY, BUNDLE) else base / "bootstrap"
        old[name] = (path / name).read_bytes()
        if digest(old[name]) != pin:
            raise ValueError(f"Не совпадает SHA-256 исходного файла {name}")
    return old


def materialize(root, old):
    with ZipFile(BytesIO(old[BUNDLE])) as archive:
        archive.extractall(root / "bundle")
    for name, data in unpack(old[START])[0].items():
        target = root / "bootstrap" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    subprocess.run(["git", "apply", "--whitespace=error", HERE / "classroom.patch"],
                   cwd=root, check=True)
    subprocess.run(["git", "apply", "--whitespace=error", HERE / "guest-20261223.patch"],
                   cwd=root / "bundle", check=True)

    for name in ("setup/Prepare-ExamLab.ps1", "setup/software/modules/Inventory.ps1"):
        shutil.copyfile(root / "bundle" / name, root / "bootstrap" / name)


def test(root):
    # Изолированная раскладка тестов, только модули из собранных поставок.
    project = root / "bundle"
    shutil.copytree(HERE / "tests", project / "tests")
    shutil.copytree(root / "bootstrap/setup/inventory", project / "setup/inventory")
    shutil.copytree(HERE / "vm103", project / "vm/proxmox")
    shutil.copytree(HERE.parents[1] / "tests/support", project / "tests/support")
    for path in sorted((project / "tests/windows").glob("*/*.ps1")):
        print(path.name, flush=True)
        subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", path], check=True)


def pack(members):
    buf = BytesIO()
    with ZipFile(buf, "w") as archive:
        for name, data in sorted(members.items()):
            archive.writestr(ZipInfo(name), data, ZIP_DEFLATED)
    return buf.getvalue()


def read_tree(path):
    return {p.relative_to(path).as_posix(): p.read_bytes() for p in path.rglob("*") if p.is_file()}


def build(root, old, revision):
    if not re.fullmatch("[0-9a-f]{40}", revision) or revision == OLD:
        raise ValueError("Нужна новая полная ревизия Git")
    members = read_tree(root / "bundle")
    path = "setup/Install-FromHttps.ps1"
    members[path] = members[path].replace(OLD.encode(), revision.encode())
    if f"'{CAB}' = '{PIN}'".encode() not in members[path]:
        raise ValueError("Нет закреплённого CAB в установщике")
    # Отдельный список для сравнения проверенного ZIP с реальной установкой.
    runtime = {"windows/ExamLab.psm1", "windows/ExamLab.Controller.psm1", "windows/exam-lab.ps1",
               "windows/ExamLab.LtiClient.ps1", "windows/ExamLab.LtiCertificate.ps1",
               "windows/ExamLab.LocalAccounts.ps1", "windows/ExamLab.AutoLogon.ps1",
               "windows/ExamLab.Usb.psm1", "windows/ExamNetwork.psm1"}
    runtime.update(name for name in members["setup/installed-dependencies.txt"].decode("utf-8-sig").splitlines()
                   if name.startswith("windows/"))
    runtime.update(name for name in members if name.startswith("setup/installer/modules/"))
    runtime.update((path, "setup/Install-ExamLabIdea.ps1", "setup/Prepare-ExamLab.ps1",
                    "setup/software/modules/Inventory.ps1"))
    members["setup/guest-build.json"] = json.dumps({
        "Release": revision, "Files": {name: digest(members[name]).upper() for name in sorted(runtime)}
    }, sort_keys=True).encode()
    bundle = pack(members)
    expanded = sum(map(len, members.values()))
    entry = replace_once(old[ENTRY].decode(), OLD, revision)
    entry = replace_once(entry, PINS[BUNDLE], digest(bundle)).encode()
    output = {ENTRY.replace(OLD, revision): entry, BUNDLE.replace(OLD, revision): bundle}
    shared = read_tree(root / "bootstrap")
    for name in (START, SCRIPT):
        check = name == SCRIPT
        files, prior = unpack(old[name])
        native = files.pop(NATIVE).decode("utf-8-sig")
        if files != {k: v for k, v in unpack(old[START])[0].items() if k != NATIVE}:
            raise ValueError("Разные вспомогательные модули Check и Apply")
        native = native.replace(OLD, revision)
        for key, data in [(ENTRY, entry), (BUNDLE, bundle)]:
            native = replace_once(native, f"SHA256='{PINS[key]}'; Bytes={len(old[key])}",
                                  f"SHA256='{digest(data)}'; Bytes={len(data)}")
        native = replace_once(native, "ExpandedBytes=2537408; Tool=$false",
                              f"ExpandedBytes={expanded}; Tool=$false")
        cab = f"@{{Name='{CAB}'; SHA256='{PIN}'; Bytes={SIZE}; ExpandedBytes=$null}}"
        native = replace_once(native, "$tools = @(", "$tools = @(" + cab + ", ")
        files = {**shared, NATIVE: native.encode("utf-8-sig")}
        payload, current = render_payload(files, check)
        text = old[name].decode("utf-8-sig").replace("\r\n", "\n")
        text = replace_once(replace_once(text, prior, current), OLD, revision)
        if check:
            data = (payload + "\n\n" + text.split("\n\n", 1)[1]).encode("utf-8-sig")
        else:
            head = text[:text.index("rem EXAMLAB_BOOTSTRAP:")]
            tail = text[text.index("\n\n:NativePowerShell\n"):]
            data = (head + payload + tail).replace("\n", "\r\n").encode()
        if unpack(data)[0] != files:
            raise ValueError(f"Ошибка сборки {name}")
        output[name.replace(OLD, revision)] = data
    script = output[SCRIPT.replace(OLD, revision)]
    cmd = replace_once(old[CHECK].decode(), OLD, revision)
    cmd = replace_once(cmd, f"$size = {len(old[SCRIPT])}", f"$size = {len(script)}")
    output[CHECK] = replace_once(cmd, PINS[SCRIPT], digest(script)).encode()
    for name, data in [*members.items(), *files.items(), *output.items()]:
        if OLD.encode() in data or b"strict-seat.json" in data:
            raise ValueError(f"Устаревшая привязка в {name}")
    return output


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("cab", type=Path)
    parser.add_argument("revision")
    parser.add_argument("output", type=Path)
    parser.add_argument("--test", action="store_true")
    args = parser.parse_args()
    if args.cab.stat().st_size != SIZE or digest(args.cab.read_bytes()) != PIN:
        raise ValueError("Неверный CAB Microsoft")
    old = checked(args.base)
    with TemporaryDirectory() as temp:
        root = Path(temp)
        materialize(root, old)
        files = build(root, old, args.revision)
        if args.test:
            # Испытываем содержимое готового архива после подстановки ревизии.
            with ZipFile(BytesIO(files[BUNDLE.replace(OLD, args.revision)])) as package:
                package.extractall(root / "bundle")
            test(root)
    args.output.mkdir()
    (args.output / "bootstrap").mkdir()
    for name, data in files.items():
        parent = args.output if name.startswith("exam-lab-") else args.output / "bootstrap"
        (parent / name).write_bytes(data)
    manifest = dict(revision=args.revision, previous=OLD,
                    hashes={k: digest(v) for k, v in sorted(files.items())})
    (args.output / "hashes.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    main()
