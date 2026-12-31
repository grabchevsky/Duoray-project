"""Run the PHP entry points with a private copy of the app and SQLite database."""
import http.client
import json
import re
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]


class WebTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        (root / 'duolytics').mkdir()
        for source in (ROOT / 'duolytics').glob('*.php'):
            shutil.copy(source, root / 'duolytics')
        shutil.copytree(ROOT / 'duolytics/public_html', root / 'duolytics/public_html')
        shutil.copy(ROOT / 'tests/router.php', root)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            self.port = sock.getsockname()[1]
        server = subprocess.Popen(
            ['php', '-d', f'session.save_path={root}', '-S', f'127.0.0.1:{self.port}', 'router.php'],
            cwd=root,
        )
        self.addCleanup(server.wait, timeout=5)
        self.addCleanup(server.terminate)
        self.cookie = ''
        for _ in range(100):
            try:
                page = self.request('lk', '/?register=1')[1].decode()
                break
            except ConnectionRefusedError:
                time.sleep(0.02)
        else:
            self.fail('PHP server did not start')
        self.csrf = re.search('name="csrf" value="([a-f0-9]+)"', page)[1]
        self.form('register', login='duo-test', password='temporary-test-value')
        page = self.request('lk', '/')[1].decode()
        self.csrf = re.search('name="csrf" value="([a-f0-9]+)"', page)[1]
        self.db = sqlite3.connect(root / 'duolytics/duolytics-private/duolytics.sqlite')
        self.addCleanup(self.db.close)

    def request(self, subdomain, path, body=None, headers=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        try:
            fields = {'Host': subdomain + '.duolytics.space', **(headers or {})}
            if subdomain == 'lk' and self.cookie:
                fields['Cookie'] = self.cookie
            conn.request('GET' if body is None else 'POST', path, body, fields)
            response = conn.getresponse()
            if response.getheader('Set-Cookie'):
                self.cookie = response.getheader('Set-Cookie').split(';')[0]
            return response.status, response.read(), response.getheader('Location')
        finally:
            conn.close()

    def form(self, action, **fields):
        data = urlencode(dict(action=action, csrf=self.csrf, **fields))
        status, body, location = self.request('lk', '/', data, {
            'Content-Type': 'application/x-www-form-urlencoded',
        })
        self.assertEqual(status, 303, body)
        return location

    def test_robots_policy_on_add_and_change(self):
        for host in ('present', 'empty', 'redirect', 'denied', 'unavailable', 'timeout',
                     'unresolved', 'internal', 'mixed', 'linklocal'):
            with self.subTest(host=host):
                self.assertEqual(self.form('add', origin=host+'.test'), '/?add=1')
                self.assertEqual(self.db.execute('SELECT COUNT(*) FROM sites').fetchone()[0], 0)
        self.form('add', origin='https://Missing.test:8443/page?x=1')
        self.form('settings', site=1, origin='present.test', durations='1')
        self.assertEqual(self.db.execute('SELECT origin,durations FROM sites').fetchall(),
                         [('https://missing.test:8443', 0)])
        self.form('settings', site=1, origin='gone.test', durations='1')
        self.form('add', origin='ipv6.test')
        self.assertEqual(self.db.execute('SELECT origin,durations FROM sites ORDER BY id').fetchall(),
                         [('https://gone.test', 1), ('https://ipv6.test', 0)])

    def test_one_sample_for_resumed_view(self):
        self.form('add', origin='missing.test', durations='1')
        key, origin = self.db.execute('SELECT public,origin FROM sites').fetchone()
        for event in [{'kind': 'view'}, {'kind': 'duration', 'seconds': 2},
                      {'kind': 'duration', 'seconds': 4, 'continuation': True}]:
            status, data, _ = self.request('st', '/?api=collect',
                json.dumps(dict(site=key, path='/home', **event)),
                {'Origin': origin, 'Content-Type': 'text/plain'})
            self.assertEqual(status, 200, data)
        self.assertEqual(self.db.execute('SELECT sum(views),sum(seconds),sum(samples) FROM hourly').fetchone(),
                         (1, 6, 1))

    def test_verification_and_vpn_routes(self):
        status, _, location = self.request('aaa', '/')
        self.assertEqual((status, location), (302, 'https://aaa.duolytics.space/session/'))
        self.assertEqual(self.request('aaa', '/?asset=verify.js')[0], 404)
        for asset in ('sync.py', 'install.sh'):
            status, body, _ = self.request('vpn', '/?asset='+asset)
            self.assertEqual(status, 200)
            self.assertEqual(body, (ROOT / 'duolytics/vpn' / asset).read_bytes())
