#!/usr/bin/env python3
"""Собирает HTTPS-выпуск пилота и проверяемый CMD для загрузки по HTTP."""

import argparse
import base64
import hashlib
import io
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
    "setup/Prepare-ExamLab.ps1",
    "setup/Install-ExamLabIdea.ps1",
    "setup/Install-LocalPilot.ps1",
    "setup/ExamLabRootTrust.ps1",
    "setup/ExamLabEnrollment.ps1",
    "setup/Collect-ExamLabDiagnostics.ps1",
    "setup/ExamLabMaintenance.ps1",
    "setup/ExamLabMaintenance.Core.ps1",
    "setup/Install-ExamLabWazuh.ps1",
    "windows/ExamLab.psm1",
    "windows/ExamLab.Usb.psm1",
    "windows/ExamLab.Controller.psm1",
    "windows/ExamNetwork.psm1",
    "windows/exam-lab.ps1",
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
LEGACY_TRACE_SOURCES = (
    "tests/windows-fileio-light.ps1",
    "tests/Export-ExamLabFileTrace.ps1",
)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def published_tools(git, revision, tools_dir):
    manifest = git("show", f"{revision}:vm/proxmox/windows-release-tools.tsv").decode("utf-8")
    hashes = {}
    for line in manifest.splitlines():
        if not line or line.startswith("#"):
            continue
        name, _, _ = line.split("\t")
        if not re.fullmatch(r"[A-Za-z0-9._-]+", name) or name in {".", ".."} or name in hashes:
            raise ValueError(f"Недопустимое или повторное имя инструмента: {name}")
        source = tools_dir / name
        if not source.is_file() or source.is_symlink() or source.stat().st_size == 0:
            raise ValueError(f"Требуется непустой обычный файл: {source}")
        with source.open("rb") as stream:
            hashes[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    if hashes.get(PWSH_MSI) != PWSH_SHA256:
        raise ValueError(f"{PWSH_MSI} не соответствует SHA-256 опубликованного выпуска PowerShell")
    if WINDIRSTAT_MSI in hashes and hashes[WINDIRSTAT_MSI] != WINDIRSTAT_SHA256:
        raise ValueError(f"{WINDIRSTAT_MSI} не соответствует SHA-256 опубликованного выпуска WinDirStat")
    if EDGE_MSI in hashes and hashes[EDGE_MSI] != EDGE_SHA256:
        raise ValueError(f"{EDGE_MSI} не соответствует SHA-256 опубликованного выпуска Edge")
    return hashes


def fill_template(template, substitutions):
    return re.sub(r"@([A-Z][A-Z0-9_]*)@", lambda match: str(substitutions[match[1]]), template)


def read_root(path):
    certificate = path.read_bytes()
    if not 0 < len(certificate) <= 16384:
        raise ValueError(f"Файл CA имеет неожиданный размер: {path}")
    checked = subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-in", str(path),
         "-subject", "-issuer", "-nameopt", "RFC2253", "-ext", "basicConstraints", "-checkend", "0", "-noout"],
        check=True, capture_output=True, text=True,
    )
    lines = checked.stdout.splitlines()
    if (len(lines) < 4 or not lines[0].startswith("subject=") or not lines[1].startswith("issuer=")
            or lines[0].partition("=")[2] != lines[1].partition("=")[2] or "CA:TRUE" not in checked.stdout):
        raise ValueError(f"Требуется действующий публичный корневой CA в DER: {path}")
    return certificate


def read_recovery_public_key(path):
    value = path.read_bytes()
    if not 0 < len(value) <= 1024:
        raise ValueError("Укажите публичный ключ RSA в формате DER SubjectPublicKeyInfo")
    checked = subprocess.run(
        ["openssl", "pkey", "-pubin", "-inform", "DER", "-in", str(path), "-text", "-noout"],
        check=True, capture_output=True, text=True,
    )
    if not checked.stdout.startswith("Public-Key: (3072 bit)\nModulus:\n"):
        raise ValueError("Для хранения аварийного пароля требуется публичный ключ RSA-3072")
    canonical = subprocess.run(
        ["openssl", "pkey", "-pubin", "-inform", "DER", "-in", str(path), "-pubout", "-outform", "DER"],
        check=True, capture_output=True,
    )
    if value != canonical.stdout:
        raise ValueError("Укажите один публичный ключ RSA в формате DER SubjectPublicKeyInfo")
    return value


def read_recovery_ssh_key(path):
    fields = path.read_text(encoding="utf-8").split()
    if len(fields) < 2 or fields[0] != "ssh-ed25519":
        raise ValueError("Укажите публичный ключ оператора SSH Ed25519")
    raw = base64.b64decode(fields[1], validate=True)
    header = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
    if len(raw) != len(header) + 32 or not raw.startswith(header) or base64.b64encode(raw).decode() != fields[1]:
        raise ValueError("Публичный ключ оператора SSH Ed25519 повреждён")
    return f"ssh-ed25519 {fields[1]}\n".encode("ascii")


def bootstrap_pem(certificate):
    body = textwrap.wrap(base64.b64encode(certificate).decode("ascii"), width=64)
    commands = [('>', '-----BEGIN CERTIFICATE-----')]
    commands.extend(('>>', line) for line in [*body, '-----END CERTIFICATE-----'])
    return "\n".join(f'{redirect} "%WORK%\\controller-ca.pem" echo {line}' for redirect, line in commands)


def bootstrap_payload(name, script):
    encoded = base64.b64encode(script).decode("ascii")
    return "\n".join(f"rem EXAMLAB_{name}:{line}" for line in textwrap.wrap(encoded, width=100))


def render_cmd(template, substitutions):
    cmd = fill_template(template, substitutions)
    return cmd.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")


def build_check_script(native, substitutions):
    payloads = (substitutions["EARLY_CHECK_PAYLOAD"], substitutions["INVENTORY_PAYLOAD"])
    comments = "\n".join(f"# {line}" for payload in payloads for line in payload.splitlines())
    script = fill_template(native, {**substitutions, "CHECK_ONLY": "$true"})
    return f"{comments}\n\n{script}".encode("utf-8-sig")


def bootstrap_private_paths(core):
    start = "# BEGIN EXAMLAB BOOTSTRAP PRIVATE PATHS\n"
    end = "\n# END EXAMLAB BOOTSTRAP PRIVATE PATHS"
    script = core.decode("utf-8-sig").replace("\r\n", "\n")
    _, found_start, remainder = script.partition(start)
    functions, found_end, _ = remainder.partition(end)
    if not found_start or not found_end or not functions.strip():
        raise ValueError("Не найден блок защиты путей для раннего запуска")
    return functions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default=f"https://{PILOT_CONTROLLER_IP}:21650/install")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--revision", default="HEAD", help="Точная Git-ревизия исходников")
    parser.add_argument("--launcher", type=Path, required=True, help="Путь к файлу Start-ExamLab.cmd для HTTP")
    parser.add_argument("--check-launcher", type=Path, help="Путь к Check-ExamLab.cmd для запуска только Check")
    parser.add_argument("--check-script-base-url", default="", help="Адрес каталога сценариев Check по HTTP или HTTPS")
    parser.add_argument("--controller-ca", type=Path, required=True, help="Публичный CA контроллера в DER")
    parser.add_argument("--squid-ca", type=Path, help="Устаревший аргумент; не используется, CA Squid не импортируется")
    parser.add_argument("--tools-dir", type=Path, required=True, help="Проверенные файлы для HTTPS-публикации пилота")
    parser.add_argument("--moodle-activity-url", default="", help="HTTPS-адрес открываемой ярлыком LTI-активности Moodle")
    parser.add_argument("--file-trace-exam", default="", help="Точный examId для файловой пробы этой поставки")
    parser.add_argument("--lti-proof-origin", default="", help="Точный HTTPS origin привязки Exam Guest")
    parser.add_argument("--lti-issuer-sha256", default="", help="SHA-256 DER выделенной CA сертификатов Exam Guest")
    parser.add_argument("--lti-issuer-certificate", type=Path, help="Публичный DER сертификат выделенной CA Exam Guest")
    parser.add_argument("--recovery-encryption-key", type=Path, help="Публичный RSA-3072 DER для аварийных паролей")
    parser.add_argument("--recovery-ssh-key", type=Path, required=True, help="Публичный ключ Ed25519 оператора")
    args = parser.parse_args()
    if args.squid_ca is not None:
        print("--squid-ca устарел и игнорируется: CA Squid не читается и не импортируется.", file=sys.stderr)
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
    if len({bool(args.lti_proof_origin), bool(args.lti_issuer_sha256), bool(args.lti_issuer_certificate)}) != 1:
        parser.error("--lti-proof-origin, --lti-issuer-sha256 и --lti-issuer-certificate передаются вместе")
    if args.lti_proof_origin:
        origin = re.fullmatch(r"https://[a-z0-9][a-z0-9.-]*:([1-9][0-9]{0,4})", args.lti_proof_origin)
        if not origin or int(origin[1]) == 443 or int(origin[1]) > 65535:
            parser.error("--lti-proof-origin требует точный HTTPS origin с отдельным портом")
        if not re.fullmatch(r"[a-fA-F0-9]{64}", args.lti_issuer_sha256):
            parser.error("--lti-issuer-sha256 требует 64 шестнадцатеричные цифры")
        try:
            lti_issuer = read_root(args.lti_issuer_certificate)
        except (ValueError, OSError, subprocess.CalledProcessError) as exc:
            parser.error(str(exc))
        if sha256(lti_issuer) != args.lti_issuer_sha256.lower():
            parser.error("Публичный DER сертификат Exam Guest не соответствует отпечатку")
    if args.file_trace_exam and not re.fullmatch(r"file-trace-[A-Za-z0-9._-]{1,53}", args.file_trace_exam):
        parser.error("--file-trace-exam требует допустимый examId с префиксом file-trace-")
    if args.moodle_activity_url and not re.fullmatch(
        r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?/mod/lti/view\.php\?id=[1-9][0-9]*", args.moodle_activity_url
    ):
        parser.error("--moodle-activity-url требует HTTPS-адрес LTI-активности Moodle с id")
    try:
        activity_port = urlsplit(args.moodle_activity_url).port
    except ValueError:
        parser.error("--moodle-activity-url: неверный номер порта")
    if activity_port == 0:
        parser.error("--moodle-activity-url: неверный номер порта")
    if args.launcher.suffix.lower() != ".cmd" or args.launcher.resolve().is_relative_to(args.output.resolve()):
        parser.error("--launcher: укажите путь к файлу .cmd вне каталога HTTPS-публикации")
    if args.check_launcher and (
        args.check_launcher.suffix.lower() != ".cmd"
        or args.check_launcher.resolve().is_relative_to(args.output.resolve())
        or args.check_launcher.resolve() == args.launcher.resolve()
    ):
        parser.error("--check-launcher: укажите отдельный путь .cmd вне каталога HTTPS-публикации")
    check_base = args.check_script_base_url.rstrip("/")
    if args.check_script_base_url:
        if not args.check_launcher or not re.fullmatch(r"https?://[A-Za-z0-9.-]+(?::[0-9]+)?/[A-Za-z0-9/_-]+", check_base):
            parser.error("--check-script-base-url требует --check-launcher и адрес каталога публикации")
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

    revision = git("rev-parse", "--verify", "--end-of-options", f"{args.revision}^{{commit}}").decode("ascii").strip()
    trace_sources = TRACE_SOURCES if git("ls-tree", revision, "windows/trace") else LEGACY_TRACE_SOURCES
    files = {path: git("show", f"{revision}:{path}") for path in (*SOURCES, *trace_sources)}
    if all(git("ls-tree", revision, path) for path in LTI_SOURCES):
        files.update({path: git("show", f"{revision}:{path}") for path in LTI_SOURCES})
        lti_configuration = None
        if args.lti_proof_origin:
            waiter = "windows/lti/Wait-ExamLabLtiCertificate.ps1"
            if not git("ls-tree", revision, waiter):
                parser.error("Настройка LTI требует проверки готовности сертификата перед запуском браузера")
            files[waiter] = git("show", f"{revision}:{waiter}")
            files["windows/lti-client-ca.cer"] = lti_issuer
            lti_configuration = {"proofOrigin": args.lti_proof_origin, "issuerSha256": args.lti_issuer_sha256.lower()}
        files["windows/lti-client.json"] = json.dumps(lti_configuration).encode("utf-8")
    elif args.lti_proof_origin:
        parser.error("Настройка LTI требует ревизию с клиентом сертификатов Exam Guest")
    accounts_path = "windows/ExamLab.LocalAccounts.ps1"
    auto_logon_path = "windows/ExamLab.AutoLogon.ps1"
    sign_in_policy_path = "setup/ExamLabSignInPolicy.ps1"
    winrm_setup_path = "setup/Prepare-ExamLabWinRM.ps1"
    if git("ls-tree", revision, auto_logon_path):
        files[auto_logon_path] = git("show", f"{revision}:{auto_logon_path}")
    if git("ls-tree", revision, winrm_setup_path):
        files[winrm_setup_path] = git("show", f"{revision}:{winrm_setup_path}")
    for path in ("setup/Prepare-ExamLabOpenSSH.ps1",):
        if not git("ls-tree", revision, path):
            parser.error(f"Выбранная ревизия не содержит {path}")
        files[path] = git("show", f"{revision}:{path}")
    files["setup/recovery-operator.pub"] = recovery_ssh_key
    if recovery_key:
        for path in ("setup/ExamLabRecoveryAccount.ps1",):
            if not git("ls-tree", revision, path):
                parser.error(f"Выбранная ревизия не содержит {path}")
            files[path] = git("show", f"{revision}:{path}")
        files["setup/recovery-encryption.der"] = recovery_key
        files["setup/recovery-operator.pub"] = recovery_ssh_key
        files["setup/recovery-config.json"] = json.dumps({"keyId": sha256(recovery_key)}).encode("ascii")
    local_accounts = ""
    if git("ls-tree", revision, accounts_path):
        files[accounts_path] = git("show", f"{revision}:{accounts_path}")
        local_accounts = files[accounts_path].decode("utf-8-sig") + "\n"
    sign_in_policy = ""
    if git("ls-tree", revision, sign_in_policy_path):
        sign_in_policy = git("show", f"{revision}:{sign_in_policy_path}").decode("utf-8-sig")
    files["windows/file-trace-exam.txt"] = args.file_trace_exam.encode("utf-8")
    response_pin = re.search(rb"(?m)^\$expectedResponseSha256 = '([0-9A-F]{64})'\r?$",
                             files["setup/Install-ExamLabWazuh.ps1"])
    if not response_pin or response_pin[1].decode("ascii").lower() != sha256(files["windows/alert/exam-lab-alert.cmd"]):
        parser.error("SHA-256 команды Active Response не совпадает с закреплённым значением установщика Wazuh")
    contents = io.BytesIO()
    with zipfile.ZipFile(contents, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path, data in files.items():
            archive.writestr(zipfile.ZipInfo(path), data, zipfile.ZIP_DEFLATED)
    bundle = contents.getvalue()
    digest = sha256(bundle)
    try:
        tools_hashes = published_tools(git, revision, args.tools_dir)
    except ValueError as exc:
        parser.error(str(exc))
    filename = f"exam-lab-{revision}.zip"
    installer_name = f"exam-lab-{revision}.ps1"
    tools_url = f"{base}/exam-lab-{revision}/tools"
    tools_pins = ";\n        ".join(f"'{name}' = '{pin}'" for name, pin in tools_hashes.items())
    cmd = git("show", f"{revision}:setup/Start-ExamLab.cmd").decode("ascii")
    native = ""
    if "@NATIVE_SCRIPT@" in cmd:
        native = git("show", f"{revision}:setup/Start-ExamLab.Native.ps1.in").decode("utf-8-sig")
    if args.check_launcher and (
        "@CHECK_ONLY@" not in (native or cmd)
        or "@BOOTSTRAP_ARGUMENTS@" not in cmd
        or "@INVENTORY_PAYLOAD@" not in cmd
    ):
        parser.error("--check-launcher требует ревизию с поддержкой входа Check")
    if args.check_launcher and native and not check_base:
        parser.error("--check-launcher для раздельной поставки требует --check-script-base-url")
    if check_base and not native:
        parser.error("--check-script-base-url требует ревизию с отдельным сценарием Check")
    include_expanded_sizes = "@BUNDLE_EXPANDED_BYTES@" in (native or cmd)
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
    template = git("show", f"{revision}:setup/Install-FromHttps.ps1.in").decode("utf-8-sig")
    installer = fill_template(template, {
        "BUNDLE_URL": f"{base}/{filename}",
        "BUNDLE_SHA256": digest,
        "REVISION": revision,
        "CONTROLLER_URL": f"https://{url.netloc}/exam/v1/poll",
        "ENROLLMENT_URL": f"https://{url.netloc}/install/enroll",
        "TOOLS_URL": tools_url,
        "TOOLS_SHA256": f"@{{{tools_pins}}}",
        "GRADLE_CACHE_URL": f"{tools_url}/gradle-exam-cache.zip",
        "LGPO_URL": f"{tools_url}/LGPO.zip",
        "PFE_URL": f"{tools_url}/PolicyFileEditor-3.0.1.zip",
        "WAZUH_URL": f"{tools_url}/wazuh-agent-4.14.10-1.msi",
        "MOODLE_ACTIVITY_URL": args.moodle_activity_url,
        "MAINTENANCE_CORE": local_accounts + files["setup/ExamLabMaintenance.Core.ps1"].decode("utf-8-sig"),
        "ENROLLMENT_CORE": files["setup/ExamLabEnrollment.ps1"].decode("utf-8-sig"),
        "SIGN_IN_POLICY": sign_in_policy,
    })
    load_roots = "\n    ".join(
        "$examLabStartCertificates.Add((ConvertFrom-PinnedRoot "
        f"([Convert]::FromBase64String('{base64.b64encode(cert).decode('ascii')}')) '{sha256(cert)}'))"
        for cert in (certificate,)
    )
    entrypoint = git("show", f"{revision}:setup/Start-ExamLab.ps1.in").decode("utf-8-sig")
    entrypoint = fill_template(entrypoint, {
        "ROOT_TRUST": files["setup/ExamLabRootTrust.ps1"].decode("utf-8-sig"),
        "LOAD_ROOTS": load_roots,
        "INSTALLER": installer,
        "DIAGNOSTICS_COLLECTOR": files["setup/Collect-ExamLabDiagnostics.ps1"].decode("utf-8-sig"),
    })
    installer_bytes = entrypoint.encode("utf-8-sig")

    # Windows 10 Schannel curl compares the server DNS name even with an IP SAN.
    native_base = base
    curl_resolve = ""
    if url.hostname == PILOT_CONTROLLER_IP:
        native_host = f"{PILOT_CONTROLLER_DNS}:{url.port}" if url.port else PILOT_CONTROLLER_DNS
        native_base = f"https://{native_host}{url.path}"
        curl_resolve = f' --resolve "{PILOT_CONTROLLER_DNS}:{url.port or 443}:{url.hostname}"'

    cmd_substitutions = {
        "REVISION": revision,
        "CONTROLLER_CA_PEM": bootstrap_pem(certificate),
        "CONTROLLER_CA_BASE64": base64.b64encode(certificate).decode("ascii"),
        "CONTROLLER_CA_SHA256": sha256(certificate),
        "CONTROLLER_CA_THUMBPRINT": hashlib.sha1(certificate, usedforsecurity=False).hexdigest(),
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
        "EARLY_CHECK_PAYLOAD": bootstrap_payload("EARLY_CHECK", files["setup/Prepare-ExamLab.ps1"]),
        "EDGE_REQUIRED": "$true" if args.moodle_activity_url else "$false",
        "SIGN_IN_POLICY": sign_in_policy,
    }
    if "@BOOTSTRAP_PRIVATE_PATHS@" in (native or cmd):
        cmd_substitutions["BOOTSTRAP_PRIVATE_PATHS"] = local_accounts + bootstrap_private_paths(
            files["setup/ExamLabMaintenance.Core.ps1"]
        )
    if "@BOOTSTRAP_NATIVE_CS@" in native:
        cmd_substitutions["BOOTSTRAP_NATIVE_CS"] = git(
            "show", f"{revision}:setup/ExamLab.Bootstrap.Native.cs"
        ).decode("utf-8-sig").rstrip()
    if "@INVENTORY_PAYLOAD@" in cmd:
        inventory = git("show", f"{revision}:setup/ExamLabInventory.ps1")
        cmd_substitutions["INVENTORY_PAYLOAD"] = bootstrap_payload("INVENTORY", inventory)
        cmd_substitutions["CHECK_ONLY"] = "$false"
        cmd_substitutions["BOOTSTRAP_ARGUMENTS"] = "\n".join(
            f'set "EXAMLAB_ARG{number}=%~{number}"'
            for number in range(1, 6 if "$env:EXAMLAB_ARG5" in native else 5)
        )
    if native:
        cmd_substitutions["NATIVE_SCRIPT"] = fill_template(native, cmd_substitutions)
    launcher_bytes = render_cmd(cmd, cmd_substitutions)
    check_script_path = None
    if args.check_launcher:
        if native:
            check_script_name = f"check-{revision}.ps1"
            check_script_path = args.check_launcher.with_name(check_script_name)
            check_script_bytes = build_check_script(native, cmd_substitutions)
            check_script_url = f"{check_base}/{check_script_name}"
            check_cmd = git("show", f"{revision}:setup/Check-ExamLab.cmd").decode("ascii")
            check_launcher_bytes = render_cmd(check_cmd, {
                "CHECK_SCRIPT_URL": check_script_url,
                "CHECK_SCRIPT_BYTES": len(check_script_bytes),
                "CHECK_SCRIPT_SHA256": sha256(check_script_bytes),
            })
        else:
            check_launcher_bytes = render_cmd(cmd, {
                **cmd_substitutions, "CHECK_ONLY": "$true", "BOOTSTRAP_ARGUMENTS": "",
            })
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
