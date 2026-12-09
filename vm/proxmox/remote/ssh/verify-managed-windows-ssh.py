#!/usr/bin/env python3
"""Проверить SSH Windows с VM по свежему owner-only отчёту контроллера."""
import argparse
import base64
from datetime import datetime, timezone
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import tempfile

FILESYSTEM_ROOT_UID = Path('/').stat().st_uid
IDENTIFIER = re.compile(r'[A-Za-z0-9._-]{1,64}')
ACCOUNT = re.compile(r'[\w.-]{1,64}', re.UNICODE)
FINGERPRINT = re.compile(r'SHA256:[A-Za-z0-9+/]{43}')
REMOTE_SCRIPT = "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); $OutputEncoding=[Console]::OutputEncoding; @{computerName=$env:COMPUTERNAME; identity=[Security.Principal.WindowsIdentity]::GetCurrent().Name} | ConvertTo-Json -Compress"
REMOTE_COMMAND = 'powershell.exe -NoProfile -NonInteractive -EncodedCommand ' + base64.b64encode(REMOTE_SCRIPT.encode('utf-16le')).decode('ascii')


def reject_symlinks(path):
    if not path.is_absolute():
        raise ValueError('Требуется абсолютный путь.')
    for component in (path, *path.parents):
        if component.is_symlink():
            raise ValueError('Символьная ссылка в защищённом пути.')


def private_file(path, uid=None):
    reject_symlinks(path)
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != (os.geteuid() if uid is None else uid) or stat.S_IMODE(metadata.st_mode) != 0o600:
        raise ValueError('Защищённый файл должен принадлежать ожидаемому пользователю и иметь права 0600.')


def secure_directory(path):
    reject_symlinks(path)
    for parent in path.parents:
        if not parent.exists():
            continue
        ancestor = parent.stat()
        trusted_sticky = ancestor.st_uid == FILESYSTEM_ROOT_UID and bool(ancestor.st_mode & stat.S_ISVTX)
        if (ancestor.st_uid not in (FILESYSTEM_ROOT_UID, os.geteuid())
                or (ancestor.st_mode & 0o022 and not trusted_sticky)):
            raise ValueError('Небезопасный родительский каталог профиля SSH.')
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = path.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise ValueError('Каталог SSH должен принадлежать текущему пользователю и иметь права 0700.')


def read_support(path, request):
    reject_symlinks(path)
    metadata = path.lstat()
    if not stat.S_ISSOCK(metadata.st_mode):
        raise ValueError('Ожидался Unix-сокет контроллера.')
    # Only root or the server itself may replace its socket directory.
    for parent in path.parents:
        current = parent.stat()
        if current.st_uid not in (FILESYSTEM_ROOT_UID, metadata.st_uid) or current.st_mode & 0o022:
            raise ValueError('Небезопасный каталог Unix-сокета.')
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.connect(str(path))
        _, peer_uid, _ = struct.unpack('=iII', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if peer_uid != metadata.st_uid:
            raise ValueError('Владелец сервера не соответствует Unix-сокету.')
        connection.sendall(json.dumps(request).encode() + b'\n')
        with connection.makefile('rb') as stream:
            payload = stream.readline(524289)
    if not payload.endswith(b'\n') or len(payload) > 524288:
        raise ValueError('Некорректный ответ контроллера.')
    result = json.loads(payload).get('result')
    if not isinstance(result, dict) or not isinstance(result.get('device'), dict) or result['device'].get('deviceId') != request['deviceId']:
        raise ValueError('Контроллер не подтвердил нужный ПК.')
    return validate_support(result.get('support'))


def validate_support(report, now=None):
    if not isinstance(report, dict) or report.get('fresh') is not True:
        raise ValueError('Нужен свежий отчёт владельца; преподавательский ответ без support не подходит.')
    if not isinstance(report.get('computerName'), str) or not IDENTIFIER.fullmatch(report['computerName']):
        raise ValueError('Некорректное имя Windows в отчёте.')
    if not isinstance(report.get('adminName'), str) or not ACCOUNT.fullmatch(report['adminName']):
        raise ValueError('Основной администратор не подтверждён.')
    if not isinstance(report.get('sshFingerprint'), str) or not FINGERPRINT.fullmatch(report['sshFingerprint']):
        raise ValueError('Отпечаток узла не подтверждён.')
    received = datetime.strptime(report.get('receivedUtc', ''), '%Y-%m-%dT%H:%M:%S.%fZ').replace(tzinfo=timezone.utc)
    age = ((now or datetime.now(timezone.utc)) - received).total_seconds()
    if not 0 <= age < 90:
        raise ValueError('Отчёт контроллера устарел или датирован будущим.')
    return report


def scanned_key(output, host, fingerprint, port=22):
    lines = [line for line in output.splitlines() if line and not line.startswith('#')]
    if len(lines) != 1:
        raise ValueError('Ожидался один Ed25519 ключ узла.')
    fields = lines[0].split()
    known_host = host if port == 22 else f'[{host}]:{port}'
    if len(fields) != 3 or fields[0] != known_host or fields[1] != 'ssh-ed25519':
        raise ValueError('SSH keyscan вернул другой узел или тип ключа.')
    blob = base64.b64decode(fields[2], validate=True)
    prefix = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'
    if len(blob) != 51 or not blob.startswith(prefix):
        raise ValueError('Некорректный Ed25519 ключ узла.')
    actual = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
    if actual != fingerprint:
        raise ValueError('Непроверенный ключ из сети не совпадает с аутентифицированным отчётом.')
    return f'{known_host} ssh-ed25519 {fields[2]}\n'


def atomic_private(path, data):
    descriptor, temporary = tempfile.mkstemp(prefix='.verify-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def update_known_hosts(directory, device, contents):
    known = directory / (device + '.known_hosts')
    owner = directory / (device + '.owner.json')
    if known.exists() or known.is_symlink():
        private_file(known)
        if not owner.exists():
            raise ValueError('Существующий known_hosts не принадлежит ExamLab.')
        private_file(owner)
        record = json.loads(owner.read_text())
        if record != {'deviceId': device, 'sha256': hashlib.sha256(known.read_bytes()).hexdigest()}:
            raise ValueError('Сторонние изменения known_hosts сохранены.')
    elif owner.exists() or owner.is_symlink():
        raise ValueError('Неполная запись known_hosts требует отдельной проверки.')
    data = contents.encode('ascii')
    # A crash between the two atomic writes leaves a detectable conflict, never
    # implicit permission to trust an unrecorded or foreign known_hosts file.
    atomic_private(known, data)
    atomic_private(owner, json.dumps({'deviceId': device, 'sha256': hashlib.sha256(data).hexdigest()}).encode())
    return known


def verify_identity(output, report):
    identity = json.loads(output.lstrip('\ufeff').strip())
    if (not isinstance(identity, dict) or identity.keys() != {'computerName', 'identity'}
            or not isinstance(identity['computerName'], str) or not isinstance(identity['identity'], str)):
        raise ValueError('SSH не подтвердил удостоверение Windows.')
    expected = report['computerName'] + '\\' + report['adminName']
    if identity['computerName'].casefold() != report['computerName'].casefold() or identity['identity'].casefold() != expected.casefold():
        raise ValueError('Реальный вход SSH не соответствует ПК и администратору в отчёте.')


def verify(args, *, runner=subprocess.run, support_reader=read_support):
    if not IDENTIFIER.fullmatch(args.device) or not IDENTIFIER.fullmatch(args.exam) or not re.fullmatch(r'[A-Za-z0-9._-]{1,64}', args.version):
        raise ValueError('Недопустимый идентификатор ПК, экзамена или версии.')
    if str(ipaddress.IPv4Address(args.host)) != args.host:
        raise ValueError('Нужен явный канонический IPv4-адрес Windows.')
    if type(args.port) is not int or not 1 <= args.port <= 65535:
        raise ValueError('Недопустимый порт SSH.')
    private_file(args.operator_key)
    secure_directory(args.operator_key.parent)
    secure_directory(args.state_dir)
    lock = args.state_dir / '.verify.lock'
    if lock.exists() or lock.is_symlink(): private_file(lock)
    descriptor = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        report = support_reader(args.socket, {'action':'details', 'examId':args.exam, 'version':args.version, 'deviceId':args.device})
        validate_support(report)
        scanned = runner(['ssh-keyscan', '-4', '-T', '5', '-p', str(args.port), '-t', 'ed25519', args.host], capture_output=True, text=True, timeout=10, check=True)
        contents = scanned_key(scanned.stdout, args.host, report['sshFingerprint'], args.port)
        # Re-read after scanning so no stale or changed report authorizes replacement.
        latest = support_reader(args.socket, {'action':'details', 'examId':args.exam, 'version':args.version, 'deviceId':args.device})
        validate_support(latest)
        if any(latest[key] != report[key] for key in ('sshFingerprint','computerName','adminName')):
            raise ValueError('Удостоверение ПК изменилось во время проверки; повторите операцию.')
        known = update_known_hosts(args.state_dir, args.device, contents)
        command = ['ssh', '-F', '/dev/null', '-p', str(args.port), '-i', str(args.operator_key), '-o', 'IdentityAgent=none',
                   '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes', '-o', 'PasswordAuthentication=no',
                   '-o', 'KbdInteractiveAuthentication=no', '-o', 'StrictHostKeyChecking=yes',
                   '-o', 'GlobalKnownHostsFile=/dev/null', '-o', f'UserKnownHostsFile={known}',
                   '-o', 'HostKeyAlgorithms=ssh-ed25519', '-o', 'VerifyHostKeyDNS=no', '-o', 'ConnectTimeout=10',
                   '-l', report['adminName'], '--', args.host, REMOTE_COMMAND]
        connected = runner(command, capture_output=True, text=True, timeout=20, check=True)
        verify_identity(connected.stdout, report)
        return {'Status':'Verified', 'Fingerprint':report['sshFingerprint'], 'ComputerName':report['computerName'], 'AdministratorName':report['adminName']}
    finally:
        os.close(descriptor)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ('socket','device','exam','version','host'):
        parser.add_argument('--' + field, required=True, type=Path if field == 'socket' else str)
    profile = Path(os.environ.get('XDG_STATE_HOME', Path.home() / '.local/state')) / 'exam-lab/windows-ssh'
    parser.add_argument('--port', type=int, default=22)
    parser.add_argument('--operator-key', type=Path, default=profile / 'operator_ed25519')
    parser.add_argument('--state-dir', type=Path, default=profile / 'verified-hosts')
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args), ensure_ascii=False))
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        parser.exit(1, 'SSH не подтверждён: проверьте свежий отчёт владельца, ключи и доступность узла; чужие изменения сохранены.\n')

if __name__ == '__main__': main()
