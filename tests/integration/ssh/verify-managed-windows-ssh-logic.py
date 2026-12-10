#!/usr/bin/env python3
"""Настоящие пары Ed25519; keyscan/SSH и owner-only report подменены, Windows не испытывается."""
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('verifier', ROOT / 'vm/proxmox/remote/ssh/verify-managed-windows-ssh.py')
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)

def rejected(operation):
    try:
        operation()
    except (ValueError, OSError):
        return
    raise AssertionError('Expected rejection')

with tempfile.TemporaryDirectory(prefix='examlab-verify-') as name:
    directory = Path(name)
    directory.chmod(0o700)
    operator = directory / 'operator'
    host_key = directory / 'host'
    for key in (operator, host_key):
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
    host = '10.135.2.76'
    algorithm, public, *_ = host_key.with_suffix('.pub').read_text().split()
    fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(base64.b64decode(public)).digest()).decode().rstrip('=')
    report = {'fresh':True, 'computerName':'PC-505-13', 'adminName':'Teacher', 'sshFingerprint':fingerprint,
              'receivedUtc':datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')}
    args = SimpleNamespace(device='pc-test', exam='exam-a', version='1234567', host=host,
                           socket=directory / 'fixture.sock', port=22, operator_key=operator, state_dir=directory / 'verified')
    calls = []
    def source(path, request):
        assert request == {'action':'details', 'examId':'exam-a', 'version':'1234567', 'deviceId':'pc-test'}
        return report.copy()
    def runner(command, **options):
        calls.append(command)
        assert options['check'] and options['capture_output'] and options['timeout'] <= 20
        if command[0] == 'ssh-keyscan':
            assert command == ['ssh-keyscan','-4','-T','5','-p',str(args.port),'-t','ed25519',host]
            return SimpleNamespace(stdout=f'{host if args.port == 22 else f"[{host}]:{args.port}"} {algorithm} {public}\n')
        assert command[0] == 'ssh' and command[-1] == verifier.REMOTE_COMMAND
        assert command[-2] == host and command[command.index('-l') + 1] == 'Teacher'
        assert 'StrictHostKeyChecking=yes' in command and 'PasswordAuthentication=no' in command
        assert 'IdentitiesOnly=yes' in command and 'IdentityAgent=none' in command
        return SimpleNamespace(stdout=json.dumps({'computerName':'PC-505-13','identity':'PC-505-13\\Teacher'}))
    result = verifier.verify(args, runner=runner, support_reader=source)
    assert result['Status'] == 'Verified' and len(calls) == 2
    private_hash = hashlib.sha256(operator.read_bytes()).digest()
    known = args.state_dir / 'pc-test.known_hosts'
    first = known.read_bytes()
    assert known.stat().st_mode & 0o777 == 0o600
    assert verifier.verify(args, runner=runner, support_reader=source) == result
    assert known.read_bytes() == first and hashlib.sha256(operator.read_bytes()).digest() == private_hash
    # Untrusted scan cannot replace even an already owned known_hosts.
    rejected(lambda: verifier.scanned_key(f'{host} {algorithm} {public}\n', host, 'SHA256:' + 'a'*43))
    assert known.read_bytes() == first
    args.port = 16022
    assert verifier.verify(args, runner=runner, support_reader=source) == result
    assert known.read_text().startswith(f'[{host}]:16022 ssh-ed25519 ')
    for invalid_port in (0, 65536, -1):
        args.port = invalid_port
        rejected(lambda: verifier.verify(args, runner=runner, support_reader=source))
    args.port = 22
    known.write_text('foreign change\n')
    rejected(lambda: verifier.verify(args, runner=runner, support_reader=source))
    assert known.read_text() == 'foreign change\n'
    known.unlink()
    (args.state_dir / 'pc-test.owner.json').unlink()
    known.write_text('foreign file\n'); known.chmod(0o600)
    rejected(lambda: verifier.verify(args, runner=runner, support_reader=source))
    assert known.read_text() == 'foreign file\n'
    rejected(lambda: verifier.validate_support({**report, 'fresh':False}))
    rejected(lambda: verifier.validate_support({**report, 'receivedUtc':(datetime.now(timezone.utc)-timedelta(seconds=91)).isoformat(timespec='milliseconds').replace('+00:00','Z')}))
    rejected(lambda: verifier.verify_identity(json.dumps({'computerName':'OTHER','identity':'OTHER\\Teacher'}), report))
    rejected(lambda: verifier.verify_identity(json.dumps({'computerName':'PC-505-13','identity':'PC-505-13\\SomeoneElse'}), report))
    rejected(lambda: verifier.validate_support({**report, 'adminName':'Teacher; command'}))
    unsafe = directory / 'unsafe-parent'
    unsafe.mkdir(mode=0o777); unsafe.chmod(0o777)
    rejected(lambda: verifier.secure_directory(unsafe / 'leaf'))
    known.unlink(); known.symlink_to(directory / 'untrusted')
    rejected(lambda: verifier.verify(args, runner=runner, support_reader=source))
print('PASS: реальные Ed25519 fixtures; аутентифицированный свежий report закрепляет keyscan до strict SSH; чужие файлы, stale/mismatch/имена/symlink отклонены. SSH/Windows подменены.')
