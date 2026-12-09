#!/usr/bin/env python3
"""Только nginx -t: конфигурация клиентских location и bootstrap, без запуска сервера."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / 'vm/proxmox'


def checked(configuration, directory, name):
    path = directory / (name + '.conf')
    path.write_text(configuration)
    result = subprocess.run(['nginx', '-t', '-p', str(directory), '-c', str(path)],
                            capture_output=True, text=True, timeout=10)
    if result.returncode:
        raise RuntimeError(result.stderr)
    print(f'PASS nginx -t: {name}')


with tempfile.TemporaryDirectory(prefix='examlab-nginx-syntax-') as name:
    directory = Path(name)
    common = (TEMPLATES / 'exam-lab-client-network.nginx.conf.example').read_text()
    locations = '\n'.join((TEMPLATES / template).read_text() for template in (
        'exam-lab-install.nginx.conf.example', 'exam-lab-file-trace.nginx.conf.example',
        'exam-lab-diagnostics.nginx.conf.example', 'exam-lab-lti-certificate.nginx.conf.example'))
    locations = locations.replace('/srv/exam-lab-release/', str(directory / 'release') + '/')
    temporary = ' '.join(f'{kind}_temp_path {directory}/{kind};' for kind in ('client_body', 'proxy', 'fastcgi', 'scgi', 'uwsgi'))
    header = f'pid {directory}/nginx.pid; error_log {directory}/error.log; events {{}} '
    # nginx -t parses listen/upstream declarations; it does not bind or connect.
    checked(header + f'http {{ access_log off; {temporary} {common} server {{ listen 127.0.0.1:18445; {locations} }} }}', directory, 'client-locations')
    bootstrap = (TEMPLATES / 'exam-lab-bootstrap-http.nginx.conf.example').read_text()
    bootstrap = bootstrap.replace('user www-data;\n', '')
    bootstrap = bootstrap.replace('pid /run/exam-lab-http-bootstrap.pid;', f'pid {directory}/bootstrap.pid;')
    bootstrap = bootstrap.replace('error_log stderr warn;', f'error_log {directory}/bootstrap-error.log warn;')
    bootstrap = bootstrap.replace('http {', 'http {\n' + temporary, 1)
    bootstrap = bootstrap.replace('listen 10.135.250.231:80;', 'listen 127.0.0.1:18446;')
    bootstrap = bootstrap.replace('/srv/exam-lab-bootstrap', str(directory / 'bootstrap'))
    if 'location = /a {\n            deny all;' not in bootstrap:
        raise AssertionError('Bootstrap admin route is not explicitly denied.')
    checked(bootstrap, directory, 'bootstrap-http')
print('PASS: только разбор изменённых композиций; listener, TLS handshake и сеть не запускались.')
