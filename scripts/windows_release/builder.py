"""Сборка ZIP и небольших точек входа из выбранных исходников.

PowerShell, C# и шаблоны остаются отдельными файлами. Только первый CMD содержит
закреплённый ZIP раннего загрузчика: его можно скачать и запустить одним файлом.
"""

import base64
import hashlib
import io
from pathlib import PurePosixPath
import re
import textwrap
import zipfile

from .sources import collect_sources


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def fill_template(template, substitutions):
    return re.sub(
        r"@([A-Z][A-Z0-9_]*)@", lambda match: str(substitutions[match[1]]), template
    )


def zip_sources(files):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path, data in sorted(files.items()):
            archive.writestr(zipfile.ZipInfo(path), data, zipfile.ZIP_DEFLATED)
    return output.getvalue()


def payload(name, data, comment="rem"):
    encoded = base64.b64encode(data).decode("ascii")
    return "\n".join(
        f"{comment} EXAMLAB_{name}:{line}" for line in textwrap.wrap(encoded, width=100)
    )


def render_files(files, substitutions):
    return {
        name: fill_template(data.decode("utf-8-sig"), substitutions).encode("utf-8-sig")
        if name.endswith((".ps1", ".ps1.in", ".psm1"))
        else data
        for name, data in files.items()
    }


def build_bootstrap(read, substitutions, *, check_only=False):
    files = collect_sources(
        [
            "setup/bootstrap/Start-ExamLab.Native.ps1.in",
            "setup/software/Prepare-ExamLab.ps1",
            "setup/inventory/ExamLabInventory.ps1",
        ],
        read,
    )
    files = render_files(
        files, {**substitutions, "CHECK_ONLY": "$true" if check_only else "$false"}
    )
    files["setup/Start-ExamLab.Native.ps1"] = files.pop(
        "setup/Start-ExamLab.Native.ps1.in"
    )
    archive = zip_sources(files)
    loader = read("setup/bootstrap/Expand-Embedded.ps1.in").decode("utf-8-sig")
    loader = fill_template(
        loader,
        {
            "REVISION": substitutions["REVISION"],
            "BOOTSTRAP_ZIP_SHA256": sha256(archive),
            "BOOTSTRAP_ENTRY": "setup/Start-ExamLab.Native.ps1",
        },
    )
    return archive, loader


def build_check_script(read, substitutions):
    archive, loader = build_bootstrap(read, substitutions, check_only=True)
    return (payload("BOOTSTRAP", archive, "# rem") + "\n\n" + loader).encode(
        "utf-8-sig"
    )


def dependency_targets(files):
    """Статические библиотеки и ресурсы, нужные установленным entry point."""
    # Пути верхнего уровня остаются совместимыми с задачами и ARP. Библиотеки
    # сохраняют предметные каталоги. setup и windows не имеют общих имён файлов.
    candidates = {}
    for name in files:
        parts = PurePosixPath(name).parts
        if len(parts) < 3 or parts[0] not in ("setup", "windows"):
            continue
        if not any(part in ("modules", "native", "templates") for part in parts[1:-1]):
            continue
        relative = "/".join(parts[1:])
        if relative in candidates:
            raise ValueError(f"Повторный установленный путь: {relative}")
        candidates[relative] = name
    return candidates


def install_dependencies(files):
    # Только зависимости реально устанавливаемых компонентов; не Check/bootstrap.
    prefixes = (
        "windows/runtime/",
        "windows/controller/",
        "windows/accounts/",
        "windows/shared/",
        "windows/trace/",
        "windows/lti/",
        "setup/maintenance/",
        "setup/remote/ssh/",
        "setup/shared/",
    )
    selected = {name: data for name, data in files.items() if name.startswith(prefixes)}
    return "\n".join(sorted(dependency_targets(selected).values())) + "\n"


def prepare_bundle(paths, read, substitutions, extra_files=()):
    files = collect_sources(paths, read)
    if "setup/Install-ExamLabWazuh.ps1" in files:
        names = {
            "agents/wazuh/modules/Ownership.ps1": "setup/agents/wazuh/modules/Ownership.ps1",
            "agents/wazuh/modules/Service.ps1": "setup/agents/wazuh/modules/Service.ps1",
            "agents/wazuh/modules/Package.ps1": "setup/agents/wazuh/modules/Package.ps1",
            "ExamLab.LocalAccounts.ps1": "windows/ExamLab.LocalAccounts.ps1",
            "accounts/native/ExamLabLocalGroup.cs": "windows/accounts/native/ExamLabLocalGroup.cs",
        }
        # Все зависимости включены явными ссылками runner/SAM в collect_sources.
        manifest = (
            "@{\n"
            + "".join(
                f"    '{name}' = '{sha256(files[source]).upper()}'\n"
                for name, source in sorted(names.items())
            )
            + "}\n"
        ).encode("utf-8")
        files["setup/agents/wazuh/release-files.psd1"] = manifest
        substitutions = {
            **substitutions,
            "WAZUH_MANIFEST_SHA256": sha256(manifest).upper(),
        }
    files = render_files(files, substitutions)
    files.update(dict(extra_files))
    # Исполняется как ps1, а не как файл-шаблон.
    files["setup/Install-FromHttps.ps1"] = files.pop("setup/Install-FromHttps.ps1.in")
    files["setup/installed-dependencies.txt"] = install_dependencies(files).encode(
        "utf-8"
    )
    return files
