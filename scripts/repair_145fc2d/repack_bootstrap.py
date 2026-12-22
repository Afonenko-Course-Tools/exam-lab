"""Подготовка обоих загрузчиков с проверкой размеров, SHA-256 и состава вложенных архивов."""

import re
from base64 import b64decode, b64encode
from hashlib import sha256
from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

OLD = "145fc2d6f8ae249be56d887251e2cd6e43663e84"
NATIVE = "setup/Start-ExamLab.Native.ps1"
START = "Start-ExamLab.cmd"
CHECK = "Check-ExamLab.cmd"
PINS = {
    START: "54209793abef791760ff35f85b7b87cff12a24696f9272868b4bc52700849730",
    CHECK: "5b87586f0f1fb96a163e5c238f33800986946e42753673d4f84337b65cf71c5a",
    f"c-release/check-{OLD}.ps1": "6feb0d3cb94d865d6b37b02cb0106baac138f65e635e28639793d34dc4105339",
}


def digest(data):
    return sha256(data).hexdigest()


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"Expected a single match for {old[:80]!r}")
    return text.replace(old, new)


def unpack(script):
    text = script.decode("utf-8-sig").replace("\r\n", "\n")
    lines = re.findall(
        r"^(?:# )?rem EXAMLAB_BOOTSTRAP:([A-Za-z0-9+/=]+)$", text, re.MULTILINE
    )
    raw = b64decode("".join(lines), validate=True)
    if f"if ($actual -ine '{digest(raw)}')" not in text:
        raise ValueError("Embedded ZIP hash mismatch")
    with ZipFile(BytesIO(raw)) as archive:
        files = {name: archive.read(name) for name in archive.namelist()}
    return files, digest(raw)


def render_payload(files, check_only):
    buf = BytesIO()
    with ZipFile(buf, "w") as archive:
        for name, data in sorted(files.items()):
            archive.writestr(ZipInfo(name), data, ZIP_DEFLATED)
    raw = buf.getvalue()
    encoded = b64encode(raw).decode("ascii")
    prefix = ("# " if check_only else "") + "rem EXAMLAB_BOOTSTRAP:"
    return "\n".join(
        prefix + encoded[i : i + 100] for i in range(0, len(encoded), 100)
    ), digest(raw)


def rebind(text, revision, entry, bundle, expanded):
    text = replace_once(text, f"$release = '{OLD}'", f"$release = '{revision}'")
    for suffix, data in (("ps1", entry), ("zip", bundle)):
        name = f"exam-lab-{OLD}.{suffix}"
        pattern = rf"Name='{re.escape(name)}'; SHA256='[a-f0-9]{{64}}'; Bytes=\d+"
        (old,) = re.findall(pattern, text)
        new = f"Name='exam-lab-{revision}.{suffix}'; SHA256='{digest(data)}'; Bytes={len(data)}"
        text = replace_once(text, old, new)
    return replace_once(
        text,
        "ExpandedBytes=2512901; Tool=$false",
        f"ExpandedBytes={expanded}; Tool=$false",
    )


def check_rendered(data, name):
    if OLD.encode() in data or re.search(rb"@[A-Z][A-Z_0-9]*@", data):
        raise ValueError(f"Stale release or unexpanded template in {name}")


def build(revision, release_dir, base, patched):
    if not re.fullmatch("[0-9a-f]{40}", revision) or revision == OLD:
        raise ValueError("Expected new full Git revision")
    originals = {}
    for name, expected in PINS.items():
        data = (base / name).read_bytes()
        if digest(data) != expected:
            raise ValueError(f"Unexpected base file {name}")
        originals[name] = data
    bundle = (release_dir / f"exam-lab-{revision}.zip").read_bytes()
    entry = (release_dir / f"exam-lab-{revision}.ps1").read_bytes()
    if (
        f"exam-lab-{revision}.zip".encode() not in entry
        or digest(bundle).encode() not in entry
    ):
        raise ValueError("Installer is not bound to the supplied ZIP")
    check_rendered(entry, "installer")
    with ZipFile(BytesIO(bundle)) as archive:
        expanded = sum(item.file_size for item in archive.infolist())
        # Both stages must run the same readiness checks.
        shared = {
            name: archive.read(name)
            for name in (
                "setup/Prepare-ExamLab.ps1",
                "setup/software/modules/Verify.ps1",
                "setup/software/modules/Plan.ps1",
            )
        }
    for name, data in shared.items():
        src = (
            "setup/software/Prepare-ExamLab.ps1"
            if name == "setup/Prepare-ExamLab.ps1"
            else name
        )
        if data != (patched / src).read_bytes():
            raise ValueError(f"Bundle and patched tree differ for {name}")

    start = originals[START].decode().replace("\r\n", "\n")
    old_check = originals[f"c-release/check-{OLD}.ps1"]
    template = (patched / "setup/launchers/Start-ExamLab.cmd").read_text(
        encoding="ascii"
    )
    args = "\n".join(f'set "EXAMLAB_ARG{i}=%~{i}"' for i in range(1, 6))
    template = replace_once(template, "@BOOTSTRAP_ARGUMENTS@", args)
    if not start.startswith(template.split("exit /b %ERRORLEVEL%")[0]):
        raise ValueError("Unexpected change to the original CMD invocation")

    scripts = {}
    for check_only, script in ((False, originals[START]), (True, old_check)):
        files, old_hash = unpack(script)
        native = (patched / "setup/bootstrap/Start-ExamLab.Native.ps1.in").read_text(
            encoding="utf-8-sig"
        )
        # The restored template still has the Start mode hardcoded in the
        # first branch. The two UAC sites use CHECK_ONLY placeholders.
        flag = "$true" if check_only else "$false"
        native = replace_once(
            native,
            "if ($false) {\n    $action = 'Check'",
            f"if ({flag}) {{\n    $action = 'Check'",
        )
        if native.count("@CHECK_ONLY@") != 2:
            raise ValueError("Unexpected check-only template")
        native = rebind(
            native.replace("@CHECK_ONLY@", flag), revision, entry, bundle, expanded
        )
        original = files[NATIVE].decode("utf-8-sig")
        for line in original.splitlines():
            if (
                "$PSScriptRoot" in line
                or line.startswith(
                    (
                        "$runtime =",
                        "$tools =",
                        "$controllerCa =",
                        "$receiver =",
                        "$baseUrl =",
                    )
                )
            ) and line not in native:
                raise ValueError("Changed import path, trust anchor or tool metadata")
        changes = {NATIVE: native.encode("utf-8-sig"), **shared}
        for module in ("Workflow", "Runtime", "Diagnostics"):
            path = f"setup/bootstrap/modules/{module}.ps1"
            changes[path] = (patched / path).read_bytes()
        if not changes.keys() <= files.keys():
            raise ValueError("Unexpected bootstrap member")
        files.update(changes)
        for name, data in files.items():
            check_rendered(data, name)
        payload, new_hash = render_payload(files, check_only)
        if check_only:
            loader = old_check.decode("utf-8-sig").split("\n\n", 1)[1]
        else:
            loader = start.split("\n:NativePowerShell\n", 1)[1].rstrip("\n")
        loader = replace_once(replace_once(loader, old_hash, new_hash), OLD, revision)
        if check_only:
            result = (payload + "\n\n" + loader).encode("utf-8-sig")
            name = f"check-{revision}.ps1"
        else:
            text = replace_once(template, "@BOOTSTRAP_PAYLOAD@", payload)
            result = (
                replace_once(text, "@NATIVE_SCRIPT@", loader)
                .replace("\n", "\r\n")
                .encode()
            )
            name = START
        if unpack(result)[0] != files:
            raise ValueError(f"Bootstrap round trip failed for {name}")
        scripts[name] = result

    check_script = scripts[f"check-{revision}.ps1"]
    cmd = replace_once(originals[CHECK].decode(), OLD, revision)
    cmd = replace_once(cmd, f"$size = {len(old_check)}", f"$size = {len(check_script)}")
    scripts[CHECK] = replace_once(cmd, digest(old_check), digest(check_script)).encode()
    for name, data in scripts.items():
        check_rendered(data, name)
    dest = release_dir / "bootstrap"
    dest.mkdir(exist_ok=True)
    for name, data in scripts.items():
        (dest / name).write_bytes(data)
        print(digest(data), name)
