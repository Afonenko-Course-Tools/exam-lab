#!/usr/bin/env python3
"""Проверяет реальные ROOT_IMPORTS builder: только controller CA, optional ignored Squid argv."""
import argparse
import ast
import base64
import hashlib
from pathlib import Path
import runpy
from unittest.mock import patch

source = Path(__file__).resolve().parents[3] / 'scripts/build-windows-release.py'
module = runpy.run_path(str(source))
tree = ast.parse(source.read_text())
assignment = next(n for n in ast.walk(tree) if isinstance(n, ast.Assign)
                  and any(isinstance(t, ast.Name) and t.id == 'load_roots' for t in n.targets))
controller = b'controller-CA-fixture'
squid = b'old-Squid-CA-fixture'
namespace = {'certificate': controller, 'squid_certificate': squid, 'base64': base64,
             'sha256': lambda value: hashlib.sha256(value).hexdigest()}
exec(compile(ast.Module(body=[assignment], type_ignores=[]), str(source), 'exec'), namespace)
result = namespace['load_roots']
assert result.count('$examLabStartCertificates.Add') == 1
assert base64.b64encode(controller).decode() in result
assert base64.b64encode(squid).decode() not in result

class Captured(Exception):
    pass

def inspect_parser(parser):
    action = next(a for a in parser._actions if '--squid-ca' in a.option_strings)
    assert not action.required
    assert 'не используется' in action.help
    raise Captured

with patch.object(argparse.ArgumentParser, 'parse_args', inspect_parser):
    try:
        module['main']()
    except Captured:
        pass
    else:
        raise AssertionError('CLI parser inspection did not run')
# Запрещаем прочитать deprecated file даже если он передан: только argv compatibility.
assert not any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == 'read_root'
               and any(isinstance(a, ast.Attribute) and a.attr == 'squid_ca' for a in n.args)
               for n in ast.walk(tree))
print('PASS: ROOT_IMPORTS contains only controller CA; Squid argv optional, file never read.')

# Интеграция ROOT_IMPORTS с guard реального generated installer, а не только число Add.
import re
import subprocess
import tempfile
with tempfile.TemporaryDirectory(prefix='examlab-root-entry-') as directory:
    directory = Path(directory)
    installer = module['powershell_source']('setup/installer/Install-FromHttps.ps1.in')
    installer = module['fill_template'](installer, {k: '0' for k in re.findall(r'@([A-Z0-9_]+)@', installer)})
    # Guard находится в отдельном установщике, entry только проверяет ZIP и подключает его.
    entry = installer
    entry_path = directory / 'generated-entry.ps1'
    entry_path.write_text(entry, encoding='utf-8-sig')
    (directory / 'loader.ps1').write_text(result)
    test = directory / 'check.ps1'
    test.write_text((source.parents[1] / "tests/support/helpers/RootImportGuard.ps1").read_text(encoding="utf-8-sig"))
    subprocess.run(['pwsh', '-NoProfile', '-File', str(test), str(directory)], check=True)
