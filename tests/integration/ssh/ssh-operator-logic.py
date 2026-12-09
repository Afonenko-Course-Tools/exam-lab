#!/usr/bin/env python3
"""Проверка отдельного VM-ключа оператора настоящим ssh-keygen в temp-профиле."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

SCRIPT = Path(__file__).resolve().parents[3] / 'vm/proxmox/remote/ssh/prepare-windows-ssh-operator.sh'
with tempfile.TemporaryDirectory(prefix='examlab-operator-') as name:
    environment = {**os.environ, 'XDG_STATE_HOME': name}
    def run():
        return subprocess.run(['bash', str(SCRIPT)], env=environment, capture_output=True, text=True)
    first = run()
    assert first.returncode == 0, first.stderr
    private = Path(name) / 'exam-lab/windows-ssh/operator_ed25519'
    public = private.with_suffix('.pub')
    before = hashlib.sha256(private.read_bytes()).digest()
    assert private.stat().st_mode & 0o777 == 0o600
    assert private.parent.stat().st_mode & 0o777 == 0o700
    assert run().stdout == first.stdout
    assert hashlib.sha256(private.read_bytes()).digest() == before
    public.unlink()
    assert run().returncode == 0
    assert hashlib.sha256(private.read_bytes()).digest() == before
    private.chmod(0o644)
    assert run().returncode != 0
    private.chmod(0o600)
    private.write_text('broken private key')
    damaged = private.read_bytes()
    assert run().returncode != 0
    assert private.read_bytes() == damaged
    private.unlink()
    assert run().returncode != 0  # orphan public never creates a replacement
    public.unlink()
    public.symlink_to('/tmp/examlab-operator-untrusted')
    assert run().returncode != 0
    public.unlink()
    private.parent.chmod(0o755)
    assert run().returncode != 0
print('PASS: настоящий Ed25519 оператора: создание/повтор/восстановление public без смены private; malformed/orphan/symlink/права отклонены.')
