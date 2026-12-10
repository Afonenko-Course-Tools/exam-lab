#!/usr/bin/env python3
"""Собирает HTTPS-выпуск пилота и проверяемый CMD для загрузки по HTTP."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import textwrap
from urllib.parse import urlsplit
import zipfile


ROOT = Path(__file__).resolve().parents[1]
PILOT_CONTROLLER_IP = "10.135.250.231"
PILOT_CONTROLLER_DNS = "controller.exam-server-20261119.test"
# https://github.com/PowerShell/PowerShell/releases/tag/v7.6.10
PWSH_VERSION = "7.6.10"
PWSH_MSI = f"PowerShell-{PWSH_VERSION}-win-x64.msi"
PWSH_SHA256 = "7d8daea48b450d4d62fcd1ac4d6faa7ac2db5e11aba5061ee81b7496adca8c07"
# https://github.com/windirstat/windirstat/releases/tag/release/v2.9.3
WINDIRSTAT_MSI = "WinDirStat-2.9.3-x64.msi"
EDGE_MSI = "MicrosoftEdgeEnterprise-158.0.4370.45-x64.msi"
EDGE_SHA256 = "8bfccaf626627e37b72e3e57108530b1479fac5710f939e528866cc1095ca172"
WINDIRSTAT_SHA256 = "96c4c4beb63c7c5ad6b1a206f96560d7a9a2b6063f3cd175a82f392977a9af5d"
SOURCES = (
    "setup/software/Prepare-ExamLab.ps1",
    "setup/software/idea/Install-ExamLabIdea.ps1",
    "setup/installer/Install-LocalPilot.ps1",
    "setup/shared/ExamLabRootTrust.ps1",
    "setup/enrollment/ExamLabEnrollment.ps1",
    "setup/remote/diagnostics/Collect-ExamLabDiagnostics.ps1",
    "setup/maintenance/ExamLabMaintenance.ps1",
    "setup/maintenance/ExamLabMaintenance.Core.ps1",
    "setup/agents/wazuh/Install-ExamLabWazuh.ps1",
    "windows/runtime/ExamLab.psm1",
    "windows/policies/usb/ExamLab.Usb.psm1",
    "windows/controller/ExamLab.Controller.psm1",
    "windows/policies/network/ExamNetwork.psm1",
    "windows/cli/exam-lab.ps1",
    "windows/alert/ExamLabAlert.ps1",
    "windows/alert/Show-ExamLabAlert.ps1",
    "windows/alert/Test-ExamLabFileReadAudit.ps1",
    "windows/alert/Wait-ExamLabFileRead.ps1",
    "windows/alert/exam-lab-alert.cmd",
    "windows/LICENSE-exam-lab-0.1.0.txt",
)
TRACE_SOURCES = (
    "windows/trace/ExamLab.FileTrace.ps1",
    "windows/trace/windows-fileio-light.ps1",
    "windows/trace/Export-ExamLabFileTrace.ps1",
)
LTI_SOURCES = (
    "windows/lti/ExamLab.LtiCertificate.ps1",
    "windows/lti/ExamLab.LtiClient.ps1",
)


# runpy используется переносимыми тестами, поэтому добавляем только каталог
# самого сборщика, а не текущую рабочую директорию.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from windows_release.sources import DESTINATIONS, prepare_source
from windows_release.builder import (
    build_bootstrap,
    build_check_script,
    prepare_bundle,
    zip_sources,
)


def powershell_source(path, read=None, parents=()):
    if read is None:

        def read(name):
            return (ROOT / name).read_bytes()

    return prepare_source(path, read).decode("utf-8-sig")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def published_tools(git, revision, tools_dir):
    manifest = git("show", f"{revision}:vm/proxmox/windows-release-tools.tsv").decode(
        "utf-8"
    )
    hashes = {}
    for line in manifest.splitlines():
        if not line or line.startswith("#"):
            continue
        name, _, _ = line.split("\t")
        if (
            not re.fullmatch(r"[A-Za-z0-9._-]+", name)
            or name in {".", ".."}
            or name in hashes
        ):
            raise ValueError(f"Недопустимое или повторное имя инструмента: {name}")
        source = tools_dir / name
        if not source.is_file() or source.is_symlink() or source.stat().st_size == 0:
            raise ValueError(f"Требуется непустой обычный файл: {source}")
        with source.open("rb") as stream:
            hashes[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    if hashes.get(PWSH_MSI) != PWSH_SHA256:
        raise ValueError(
            f"{PWSH_MSI} не соответствует SHA-256 опубликованного выпуска PowerShell"
        )
    if WINDIRSTAT_MSI in hashes and hashes[WINDIRSTAT_MSI] != WINDIRSTAT_SHA256:
        raise ValueError(
            f"{WINDIRSTAT_MSI} не соответствует SHA-256 опубликованного выпуска WinDirStat"
        )
    if EDGE_MSI in hashes and hashes[EDGE_MSI] != EDGE_SHA256:
        raise ValueError(
            f"{EDGE_MSI} не соответствует SHA-256 опубликованного выпуска Edge"
        )
    return hashes


def fill_template(template, substitutions):
    return re.sub(
        r"@([A-Z][A-Z0-9_]*)@", lambda match: str(substitutions[match[1]]), template
    )


def read_root(path):
    certificate = path.read_bytes()
    if not 0 < len(certificate) <= 16384:
        raise ValueError(f"Файл CA имеет неожиданный размер: {path}")
    checked = subprocess.run(
        [
            "openssl",
            "x509",
            "-inform",
            "DER",
            "-in",
            str(path),
            "-subject",
            "-issuer",
            "-nameopt",
            "RFC2253",
            "-ext",
            "basicConstraints",
            "-checkend",
            "0",
            "-noout",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    lines = checked.stdout.splitlines()
    if (
        len(lines) < 4
        or not lines[0].startswith("subject=")
        or not lines[1].startswith("issuer=")
        or lines[0].partition("=")[2] != lines[1].partition("=")[2]
        or "CA:TRUE" not in checked.stdout
    ):
        raise ValueError(f"Требуется действующий публичный корневой CA в DER: {path}")
    return certificate


def read_recovery_public_key(path):
    value = path.read_bytes()
    if not 0 < len(value) <= 1024:
        raise ValueError(
            "Укажите публичный ключ RSA в формате DER SubjectPublicKeyInfo"
        )
    checked = subprocess.run(
        [
            "openssl",
            "pkey",
            "-pubin",
            "-inform",
            "DER",
            "-in",
            str(path),
            "-text",
            "-noout",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    if not checked.stdout.startswith("Public-Key: (3072 bit)\nModulus:\n"):
        raise ValueError(
            "Для хранения аварийного пароля требуется публичный ключ RSA-3072"
        )
    canonical = subprocess.run(
        [
            "openssl",
            "pkey",
            "-pubin",
            "-inform",
            "DER",
            "-in",
            str(path),
            "-pubout",
            "-outform",
            "DER",
        ],
        check=True,
        capture_output=True,
    )
    if value != canonical.stdout:
        raise ValueError(
            "Укажите один публичный ключ RSA в формате DER SubjectPublicKeyInfo"
        )
    return value


def read_recovery_ssh_key(path):
    fields = path.read_text(encoding="utf-8").split()
    if len(fields) < 2 or fields[0] != "ssh-ed25519":
        raise ValueError("Укажите публичный ключ оператора SSH Ed25519")
    raw = base64.b64decode(fields[1], validate=True)
    header = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
    if (
        len(raw) != len(header) + 32
        or not raw.startswith(header)
        or base64.b64encode(raw).decode() != fields[1]
    ):
        raise ValueError("Публичный ключ оператора SSH Ed25519 повреждён")
    return f"ssh-ed25519 {fields[1]}\n".encode("ascii")


def bootstrap_pem(certificate):
    body = textwrap.wrap(base64.b64encode(certificate).decode("ascii"), width=64)
    commands = [(">", "-----BEGIN CERTIFICATE-----")]
    commands.extend((">>", line) for line in [*body, "-----END CERTIFICATE-----"])
    return "\n".join(
        f'{redirect} "%WORK%\\controller-ca.pem" echo {line}'
        for redirect, line in commands
    )


def bootstrap_payload(name, script):
    encoded = base64.b64encode(script).decode("ascii")
    return "\n".join(
        f"rem EXAMLAB_{name}:{line}" for line in textwrap.wrap(encoded, width=100)
    )


def render_cmd(template, substitutions):
    cmd = fill_template(template, substitutions)
    return cmd.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--base-url", default=f"https://{PILOT_CONTROLLER_IP}:21650/install"
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--revision", default="HEAD", help="Точная Git-ревизия исходников"
    )
    parser.add_argument(
        "--launcher",
        type=Path,
        required=True,
        help="Путь к файлу Start-ExamLab.cmd для HTTP",
    )
    parser.add_argument(
        "--check-launcher",
        type=Path,
        help="Путь к Check-ExamLab.cmd для запуска только Check",
    )
    parser.add_argument(
        "--check-script-base-url",
        default="",
        help="Адрес каталога сценариев Check по HTTP или HTTPS",
    )
    parser.add_argument(
        "--controller-ca",
        type=Path,
        required=True,
        help="Публичный CA контроллера в DER",
    )
    parser.add_argument(
        "--squid-ca",
        type=Path,
        help="Устаревший аргумент; не используется, CA Squid не импортируется",
    )
    parser.add_argument(
        "--tools-dir",
        type=Path,
        required=True,
        help="Проверенные файлы для HTTPS-публикации пилота",
    )
    parser.add_argument(
        "--moodle-activity-url",
        default="",
        help="HTTPS-адрес открываемой ярлыком LTI-активности Moodle",
    )
    parser.add_argument(
        "--file-trace-exam",
        default="",
        help="Точный examId для файловой пробы этой поставки",
    )
    parser.add_argument(
        "--lti-proof-origin", default="", help="Точный HTTPS origin привязки Exam Guest"
    )
    parser.add_argument(
        "--lti-issuer-sha256",
        default="",
        help="SHA-256 DER выделенной CA сертификатов Exam Guest",
    )
    parser.add_argument(
        "--lti-issuer-certificate",
        type=Path,
        help="Публичный DER сертификат выделенной CA Exam Guest",
    )
    parser.add_argument(
        "--recovery-encryption-key",
        type=Path,
        help="Публичный RSA-3072 DER для аварийных паролей",
    )
    parser.add_argument(
        "--recovery-ssh-key",
        type=Path,
        required=True,
        help="Публичный ключ Ed25519 оператора",
    )
    args = parser.parse_args()
    if args.squid_ca is not None:
        print(
            "--squid-ca устарел и игнорируется: CA Squid не читается и не импортируется.",
            file=sys.stderr,
        )
    try:
        recovery_ssh_key = read_recovery_ssh_key(args.recovery_ssh_key)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    recovery_key = None
    if args.recovery_encryption_key:
        try:
            recovery_key = read_recovery_public_key(args.recovery_encryption_key)
        except (ValueError, OSError, subprocess.CalledProcessError) as exc:
            parser.error(str(exc))
    if (
        len(
            {
                bool(args.lti_proof_origin),
                bool(args.lti_issuer_sha256),
                bool(args.lti_issuer_certificate),
            }
        )
        != 1
    ):
        parser.error(
            "--lti-proof-origin, --lti-issuer-sha256 и --lti-issuer-certificate передаются вместе"
        )
    if args.lti_proof_origin:
        origin = re.fullmatch(
            r"https://[a-z0-9][a-z0-9.-]*:([1-9][0-9]{0,4})", args.lti_proof_origin
        )
        if not origin or int(origin[1]) == 443 or int(origin[1]) > 65535:
            parser.error(
                "--lti-proof-origin требует точный HTTPS origin с отдельным портом"
            )
        if not re.fullmatch(r"[a-fA-F0-9]{64}", args.lti_issuer_sha256):
            parser.error("--lti-issuer-sha256 требует 64 шестнадцатеричные цифры")
        try:
            lti_issuer = read_root(args.lti_issuer_certificate)
        except (ValueError, OSError, subprocess.CalledProcessError) as exc:
            parser.error(str(exc))
        if sha256(lti_issuer) != args.lti_issuer_sha256.lower():
            parser.error(
                "Публичный DER сертификат Exam Guest не соответствует отпечатку"
            )
    if args.file_trace_exam and not re.fullmatch(
        r"file-trace-[A-Za-z0-9._-]{1,53}", args.file_trace_exam
    ):
        parser.error(
            "--file-trace-exam требует допустимый examId с префиксом file-trace-"
        )
    if args.moodle_activity_url and not re.fullmatch(
        r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?/mod/lti/view\.php\?id=[1-9][0-9]*",
        args.moodle_activity_url,
    ):
        parser.error(
            "--moodle-activity-url требует HTTPS-адрес LTI-активности Moodle с id"
        )
    try:
        activity_port = urlsplit(args.moodle_activity_url).port
    except ValueError:
        parser.error("--moodle-activity-url: неверный номер порта")
    if activity_port == 0:
        parser.error("--moodle-activity-url: неверный номер порта")
    if args.launcher.suffix.lower() != ".cmd" or args.launcher.resolve().is_relative_to(
        args.output.resolve()
    ):
        parser.error(
            "--launcher: укажите путь к файлу .cmd вне каталога HTTPS-публикации"
        )
    if args.check_launcher and (
        args.check_launcher.suffix.lower() != ".cmd"
        or args.check_launcher.resolve().is_relative_to(args.output.resolve())
        or args.check_launcher.resolve() == args.launcher.resolve()
    ):
        parser.error(
            "--check-launcher: укажите отдельный путь .cmd вне каталога HTTPS-публикации"
        )
    check_base = args.check_script_base_url.rstrip("/")
    if args.check_script_base_url:
        if not args.check_launcher or not re.fullmatch(
            r"https?://[A-Za-z0-9.-]+(?::[0-9]+)?/[A-Za-z0-9/_-]+", check_base
        ):
            parser.error(
                "--check-script-base-url требует --check-launcher и адрес каталога публикации"
            )
        try:
            check_port = urlsplit(check_base).port
        except ValueError:
            parser.error("--check-script-base-url: неверный номер порта")
        if check_port == 0:
            parser.error("--check-script-base-url: неверный номер порта")
    try:
        certificate = read_root(args.controller_ca)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
    base = args.base_url.rstrip("/")
    url = urlsplit(base)
    if recovery_key and url.hostname != PILOT_CONTROLLER_IP:
        parser.error("Аварийный доступ рассчитан на выделенную VM ExamLab")
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?/[A-Za-z0-9/_-]+", base):
        parser.error("--base-url: укажите HTTPS-адрес каталога публикации")
    try:
        url.port
    except ValueError:
        parser.error("--base-url: неверный номер порта")
    if url.port == 0:
        parser.error("--base-url: неверный номер порта")

    def git(*command):
        return subprocess.check_output(["git", "-C", str(ROOT), *command])

    revision = (
        git("rev-parse", "--verify", "--end-of-options", f"{args.revision}^{{commit}}")
        .decode("ascii")
        .strip()
    )
    if not git("ls-tree", revision, "setup/bootstrap/Expand-Embedded.ps1.in"):
        parser.error(
            "Выберите ревизию с модульной поставкой; исторический выпуск собирайте его версией сборщика"
        )
    files = {
        DESTINATIONS.get(path, path): git("show", f"{revision}:{path}")
        for path in (*SOURCES, *TRACE_SOURCES)
    }

    def read_source(path):
        return git("show", f"{revision}:{path}")

    if all(git("ls-tree", revision, path) for path in LTI_SOURCES):
        files.update(
            {
                DESTINATIONS.get(path, path): git("show", f"{revision}:{path}")
                for path in LTI_SOURCES
            }
        )
        lti_configuration = None
        if args.lti_proof_origin:
            waiter = "windows/lti/Wait-ExamLabLtiCertificate.ps1"
            if not git("ls-tree", revision, waiter):
                parser.error(
                    "Настройка LTI требует проверки готовности сертификата перед запуском браузера"
                )
            files[DESTINATIONS.get(waiter, waiter)] = git(
                "show", f"{revision}:{waiter}"
            )
            files["windows/lti-client-ca.cer"] = lti_issuer
            lti_configuration = {
                "proofOrigin": args.lti_proof_origin,
                "issuerSha256": args.lti_issuer_sha256.lower(),
            }
        files["windows/lti-client.json"] = json.dumps(lti_configuration).encode("utf-8")
    elif args.lti_proof_origin:
        parser.error("Настройка LTI требует ревизию с клиентом сертификатов Exam Guest")
    accounts_path = "windows/accounts/ExamLab.LocalAccounts.ps1"
    auto_logon_path = "windows/accounts/ExamLab.AutoLogon.ps1"
    sign_in_policy_path = "setup/shared/ExamLabSignInPolicy.ps1"
    winrm_setup_path = "setup/remote/winrm/Prepare-ExamLabWinRM.ps1"
    if git("ls-tree", revision, auto_logon_path):
        files[DESTINATIONS.get(auto_logon_path, auto_logon_path)] = git(
            "show", f"{revision}:{auto_logon_path}"
        )
    if git("ls-tree", revision, winrm_setup_path):
        files[DESTINATIONS.get(winrm_setup_path, winrm_setup_path)] = git(
            "show", f"{revision}:{winrm_setup_path}"
        )
    for path in ("setup/remote/ssh/Prepare-ExamLabOpenSSH.ps1",):
        if not git("ls-tree", revision, path):
            parser.error(f"Выбранная ревизия не содержит {path}")
        files[DESTINATIONS.get(path, path)] = git("show", f"{revision}:{path}")
    files["setup/recovery-operator.pub"] = recovery_ssh_key
    if recovery_key:
        for path in ("setup/accounts/ExamLabRecoveryAccount.ps1",):
            if not git("ls-tree", revision, path):
                parser.error(f"Выбранная ревизия не содержит {path}")
            files[DESTINATIONS.get(path, path)] = git("show", f"{revision}:{path}")
        files["setup/recovery-encryption.der"] = recovery_key
        files["setup/recovery-operator.pub"] = recovery_ssh_key
        files["setup/recovery-config.json"] = json.dumps(
            {"keyId": sha256(recovery_key)}
        ).encode("ascii")
    if git("ls-tree", revision, accounts_path):
        files[DESTINATIONS.get(accounts_path, accounts_path)] = git(
            "show", f"{revision}:{accounts_path}"
        )
    if git("ls-tree", revision, sign_in_policy_path):
        files[DESTINATIONS.get(sign_in_policy_path, sign_in_policy_path)] = git(
            "show", f"{revision}:{sign_in_policy_path}"
        )
    files["windows/file-trace-exam.txt"] = args.file_trace_exam.encode("utf-8")
    try:
        tools_hashes = published_tools(git, revision, args.tools_dir)
    except ValueError as exc:
        parser.error(str(exc))
    filename = f"exam-lab-{revision}.zip"
    installer_name = f"exam-lab-{revision}.ps1"
    tools_pins = ";\n        ".join(
        f"'{name}' = '{pin}'" for name, pin in tools_hashes.items()
    )
    cmd = git("show", f"{revision}:setup/launchers/Start-ExamLab.cmd").decode("ascii")
    if args.check_launcher and not check_base:
        parser.error("--check-launcher требует --check-script-base-url")
    include_expanded_sizes = True
    bootstrap_tools = []
    for name, pin in tools_hashes.items():
        if name == PWSH_MSI:
            continue
        path = args.tools_dir / name
        sizes = f"Bytes={path.stat().st_size}"
        if include_expanded_sizes:
            expanded = "$null"
            if path.suffix.lower() == ".zip":
                with zipfile.ZipFile(path) as archive:
                    expanded = sum(member.file_size for member in archive.infolist())
            sizes += f"; ExpandedBytes={expanded}"
        bootstrap_tools.append(f"@{{Name='{name}'; SHA256='{pin}'; {sizes}}}")
    bundle_substitutions = {
        "REVISION": revision,
        "CONTROLLER_URL": f"https://{url.netloc}/exam/v1/poll",
        "ENROLLMENT_URL": f"https://{url.netloc}/install/enroll",
        "TOOLS_SHA256": f"@{{{tools_pins}}}",
        "MOODLE_ACTIVITY_URL": args.moodle_activity_url,
    }
    paths = [*files, "setup/Install-FromHttps.ps1.in"]
    source_files = [
        path for path in paths if path.endswith((".ps1", ".psm1", ".ps1.in"))
    ]
    extra_files = {
        path: data for path, data in files.items() if path not in source_files
    }
    files = prepare_bundle(
        source_files, read_source, bundle_substitutions, extra_files.items()
    )
    response_pin = re.search(
        rb"(?m)^\$expectedResponseSha256 = '([0-9A-F]{64})'\r?$",
        files["setup/Install-ExamLabWazuh.ps1"],
    )
    if not response_pin or response_pin[1].decode("ascii").lower() != sha256(
        files["windows/alert/exam-lab-alert.cmd"]
    ):
        parser.error(
            "SHA-256 команды Active Response не совпадает с закреплённым значением установщика Wazuh"
        )
    bundle = zip_sources(files)
    digest = sha256(bundle)
    load_roots = "\n    ".join(
        "$examLabStartCertificates.Add((ConvertFrom-PinnedRoot "
        f"([Convert]::FromBase64String('{base64.b64encode(cert).decode('ascii')}')) '{sha256(cert)}'))"
        for cert in (certificate,)
    )
    entrypoint = git("show", f"{revision}:setup/bootstrap/Start-ExamLab.ps1.in").decode(
        "utf-8-sig"
    )
    entrypoint = fill_template(
        entrypoint,
        {
            "LOAD_ROOTS": load_roots,
            "BUNDLE_FILE": filename,
            "BUNDLE_SHA256": digest,
        },
    )
    installer_bytes = entrypoint.encode("utf-8-sig")

    # Windows 10 Schannel curl compares the server DNS name even with an IP SAN.
    native_base = base
    curl_resolve = ""
    if url.hostname == PILOT_CONTROLLER_IP:
        native_host = (
            f"{PILOT_CONTROLLER_DNS}:{url.port}" if url.port else PILOT_CONTROLLER_DNS
        )
        native_base = f"https://{native_host}{url.path}"
        curl_resolve = (
            f' --resolve "{PILOT_CONTROLLER_DNS}:{url.port or 443}:{url.hostname}"'
        )

    cmd_substitutions = {
        "REVISION": revision,
        "CONTROLLER_CA_PEM": bootstrap_pem(certificate),
        "CONTROLLER_CA_BASE64": base64.b64encode(certificate).decode("ascii"),
        "CONTROLLER_CA_SHA256": sha256(certificate),
        "CONTROLLER_CA_THUMBPRINT": hashlib.sha1(
            certificate, usedforsecurity=False
        ).hexdigest(),
        "PWSH_VERSION": PWSH_VERSION,
        "CURL_RESOLVE": curl_resolve,
        "PWSH_FILE": PWSH_MSI,
        "PWSH_BYTES": (args.tools_dir / PWSH_MSI).stat().st_size,
        "PWSH_URL": f"{native_base}/exam-lab-{revision}/tools/{PWSH_MSI}",
        "PWSH_SHA256": PWSH_SHA256,
        "INSTALLER_FILE": installer_name,
        "INSTALLER_BYTES": len(installer_bytes),
        "INSTALLER_URL": f"{native_base}/{installer_name}",
        "INSTALLER_SHA256": sha256(installer_bytes),
        "DIAGNOSTICS_URL": f"{native_base}/diagnostics",
        "PREFETCH_BASE_URL": base,
        "BUNDLE_FILE": filename,
        "BUNDLE_BYTES": len(bundle),
        "BUNDLE_EXPANDED_BYTES": sum(len(data) for data in files.values()),
        "BUNDLE_SHA256": digest,
        "BOOTSTRAP_TOOLS": "@(" + ", ".join(bootstrap_tools) + ")",
        "EDGE_REQUIRED": "$true" if args.moodle_activity_url else "$false",
    }
    bootstrap_archive, loader = build_bootstrap(read_source, cmd_substitutions)
    cmd_substitutions["NATIVE_SCRIPT"] = loader
    cmd_substitutions["BOOTSTRAP_PAYLOAD"] = bootstrap_payload(
        "BOOTSTRAP", bootstrap_archive
    )
    cmd_substitutions["BOOTSTRAP_ARGUMENTS"] = "\n".join(
        f'set "EXAMLAB_ARG{number}=%~{number}"' for number in range(1, 6)
    )
    launcher_bytes = render_cmd(cmd, cmd_substitutions)
    check_script_path = None
    if args.check_launcher:
        check_script_name = f"check-{revision}.ps1"
        check_script_path = args.check_launcher.with_name(check_script_name)
        check_script_bytes = build_check_script(read_source, cmd_substitutions)
        check_script_url = f"{check_base}/{check_script_name}"
        check_cmd = git("show", f"{revision}:setup/launchers/Check-ExamLab.cmd").decode(
            "ascii"
        )
        check_launcher_bytes = render_cmd(
            check_cmd,
            {
                "CHECK_SCRIPT_URL": check_script_url,
                "CHECK_SCRIPT_BYTES": len(check_script_bytes),
                "CHECK_SCRIPT_SHA256": sha256(check_script_bytes),
            },
        )
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / filename).write_bytes(bundle)
    (args.output / installer_name).write_bytes(installer_bytes)
    args.launcher.write_bytes(launcher_bytes)
    print(f"{base}/{installer_name}")
    print(f"{installer_name}  SHA-256 {sha256(installer_bytes)}")
    print(f"{filename}  SHA-256 {digest}")
    print(f"{args.launcher}  SHA-256 {sha256(launcher_bytes)}")
    if args.check_launcher:
        if check_script_path:
            check_script_path.write_bytes(check_script_bytes)
            print(check_script_url)
            print(f"{check_script_path}  SHA-256 {sha256(check_script_bytes)}")
        args.check_launcher.write_bytes(check_launcher_bytes)
        print(f"{args.check_launcher}  SHA-256 {sha256(check_launcher_bytes)}")


if __name__ == "__main__":
    main()
