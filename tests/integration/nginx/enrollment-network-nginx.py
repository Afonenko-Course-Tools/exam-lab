#!/usr/bin/env python3
"""Изолированный Nginx-стенд: запускать через unshare -Urn, сеть хоста не меняется."""
from contextlib import closing
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import os
import ssl
import subprocess
import tempfile
from threading import Thread
import time

ROOT = Path(__file__).resolve().parents[3]

def main():
    # No host interface changes: the caller must create a separate network namespace.
    parent_namespace = os.environ.get('EXAMLAB_HOST_NETNS')
    if not parent_namespace or os.readlink('/proc/self/ns/net') == parent_namespace:
        raise SystemExit('Запустите EXAMLAB_HOST_NETNS=$(readlink /proc/self/ns/net) unshare -Urn python3 tests/integration/nginx/enrollment-network-nginx.py')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    for ip in ('10.0.0.1', '10.255.255.254', '9.255.255.255', '11.0.0.0', '192.168.1.1'):
        subprocess.run(['ip', 'addr', 'add', ip + '/32', 'dev', 'lo'], check=True)
    received = []
    class Backend(BaseHTTPRequestHandler):
        def log_message(self, *_): pass
        def do_POST(self):
            received.append(dict(self.headers))
            self.send_response(204)
            self.end_headers()
    backend = ThreadingHTTPServer(('127.0.0.1', 21651), Backend)
    second = ThreadingHTTPServer(('127.0.0.1', 21653), Backend)
    for server in (backend, second):
        Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory(prefix='examlab-nginx-') as name:
        temp = Path(name)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
                        '-keyout', str(temp / 'key.pem'), '-out', str(temp / 'cert.pem')],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        definitions = (ROOT / 'vm/proxmox/exam-lab-client-network.nginx.conf.example').read_text()
        servers = []
        for port, template in ((18443, 'exam-lab-enrollment.nginx.conf.example'),
                               (18444, 'exam-lab-classroom-enrollment.nginx.conf.example')):
            text = (ROOT / 'vm/proxmox' / template).read_text().replace('REPLACE_WITH_EXISTING_PROXY_TOKEN', 'test-proxy-secret')
            location = text[text.index('location ='):]
            definitions += text[:text.index('location =')]
            servers.append(f'''server {{
                listen 127.0.0.1:{port} ssl;
                listen [::1]:{port} ssl;
                ssl_certificate {temp}/cert.pem;
                ssl_certificate_key {temp}/key.pem;
                set_real_ip_from 0.0.0.0/0;
                set_real_ip_from ::/0;
                real_ip_header X-Real-IP;
                {location}
                location / {{ return 404; }}
            }}''')
        conf = temp / 'nginx.conf'
        conf.write_text(f'user root; pid {temp}/nginx.pid; error_log {temp}/error.log; events {{}} http {{ client_body_temp_path {temp}/client; proxy_temp_path {temp}/proxy; fastcgi_temp_path {temp}/fastcgi; scgi_temp_path {temp}/scgi; uwsgi_temp_path {temp}/uwsgi; access_log off; {definitions} ' + '\n'.join(servers) + ' }')
        checked = subprocess.run(['nginx', '-t', '-p', str(temp), '-c', str(conf)], capture_output=True)
        if checked.returncode: raise RuntimeError(checked.stderr.decode())
        process = subprocess.Popen(['nginx', '-p', str(temp), '-c', str(conf), '-g', 'daemon off;'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        context = ssl.create_default_context(cafile=str(temp / 'cert.pem'))
        def request(port, peer='127.0.0.1', *, headers=None, method='POST', path='/install/enroll', host='127.0.0.1'):
            with closing(HTTPSConnection(host, port, context=context, source_address=(peer, 0), timeout=3)) as connection:
                connection.request(method, path, body=b'{}', headers=headers or {})
                response = connection.getresponse()
                response.read()
                return response.status
        try:
            for _ in range(100):
                try:
                    request(18443)
                    break
                except OSError:
                    if process.poll() is not None: raise RuntimeError((temp / 'error.log').read_text())
                    time.sleep(.02)
            for port in (18443, 18444):
                for peer in ('10.0.0.1', '10.255.255.254'):
                    assert request(port, peer, headers={'X-Real-IP':'192.168.1.1', 'X-Forwarded-For':'9.1.2.3', 'X-ExamLab-Client-Address':'192.168.1.1', 'Authorization':'Bearer spoof', 'Cookie':'spoof=1'}) == 204
                    assert received[-1]['X-ExamLab-Client-Address'] == peer
                    assert received[-1]['X-Exam-Teacher-Proxy'] == 'test-proxy-secret'
                    assert 'Authorization' not in received[-1] and 'Cookie' not in received[-1]
                    assert request(port, peer, method='GET') == 403
                    assert request(port, peer, path='/internal') == 404
                for peer in ('127.0.0.1', '9.255.255.255', '11.0.0.0', '192.168.1.1'):
                    assert request(port, peer, headers={'X-Real-IP':'10.1.2.3', 'X-Forwarded-For':'10.1.2.3', 'X-ExamLab-Client-Address':'10.1.2.3'}) == 403
                # IPv6 uses the same TLS certificate, so disable hostname match only for this address.
                context.check_hostname = False
                assert request(port, '::1', host='::1', headers={'X-Real-IP':'10.1.2.3'}) == 403
                assert 429 in [request(port, '10.0.0.1') for _ in range(24)]
            print('PASS: настоящий TLS Nginx в отдельном netns: IPv4 10/8 принят, вне сети и IPv6 отказ, spoof headers не меняют допуск; POST, rate limit, proxy secret и внутренние маршруты сохранены.')
        finally:
            process.terminate()
            process.wait(timeout=5)
            for server in (backend, second):
                server.shutdown()
                server.server_close()

if __name__ == '__main__': main()
