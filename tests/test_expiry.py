import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import MagicMock, patch

from duolytics.duo_verify_engine import session_store

# Exercise the WSGI state machine and actual SQLite transactions without camera data.
cv2 = MagicMock()
cv2.CascadeClassifier.return_value.empty.return_value = False
mask = os.umask(0o077)
try:
    with patch.dict(sys.modules, {'cv2': cv2, 'numpy': MagicMock()}):
        from duolytics.duo_verify_engine import app
finally:
    os.umask(mask)


class ExpiryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / 'sessions.sqlite'
        self.enterContext(patch.object(session_store, 'DB', self.path))

    def post(self, endpoint, **data):
        body = json.dumps(data).encode()
        env = {'REQUEST_METHOD': 'POST', 'PATH_INFO': '/session/api/' + endpoint,
               'CONTENT_TYPE': 'application/json', 'CONTENT_LENGTH': str(len(body)),
               'HTTP_ORIGIN': app.ORIGIN, 'wsgi.input': io.BytesIO(body)}
        start = MagicMock()
        result = json.loads(b''.join(app.application(env, start)))
        self.assertTrue(start.call_args.args[0].startswith('2'), result)
        return result

    def test_pending_and_final_deadlines(self):
        with patch('time.time') as clock, closing(sqlite3.connect(self.path)) as reader:
            for success, status in [(True, 'passed'), (False, 'rejected')]:
                clock.return_value = 1000
                demo = self.post('demo')
                token = demo['url'].split('#')[1]
                self.post('begin', token=token)

                def deadline():
                    return reader.execute('SELECT expires FROM sessions WHERE id=?',
                                          (demo['session_id'],)).fetchone()[0]

                self.assertEqual(deadline(), 1900)
                with patch.object(app, 'vision', return_value=(success, [], 'position')):
                    for i in range(5):
                        clock.return_value += 2
                        self.assertEqual(deadline(), 1900)
                        result = self.post('step', token=token, stage=i if success else 0)
                self.assertEqual(result['status'], status)
                self.assertEqual(deadline(), 1910)

    def test_worker_discovers_new_sessions_and_rechecks_extended_deadline(self):
        now = 1000

        def sleep(delay):
            nonlocal now
            # Read directly to avoid invoking any request-triggered cleanup.
            with closing(sqlite3.connect(self.path)) as con, con:
                count = con.execute('SELECT COUNT(*) FROM sessions').fetchone()[0]
                if now == 1000:
                    self.assertEqual(count, 0)
                    app.create(con)
                elif now == 1840:
                    self.assertEqual(delay, 60)
                    con.execute('UPDATE sessions SET expires=1915.25')
                elif now == 1900:
                    self.assertEqual(count, 1)
                    self.assertEqual(delay, 15.25)
                elif now == 1915.25:
                    self.assertEqual(count, 0)
                    raise StopIteration
                self.assertLess(now, 1915.25)
                self.assertGreater(delay, 0)
            now += delay

        with patch('time.time', side_effect=lambda: now), patch('time.sleep', side_effect=sleep):
            with self.assertRaises(StopIteration):
                session_store.cleanup_forever()

    def test_standalone_worker_deletes_during_idle_period(self):
        script = shutil.copy(session_store.__file__, self.root)
        with app.db() as con:
            app.create(con)
            con.execute('UPDATE sessions SET expires=?', (time.time() + 0.4,))
            app.create(con)
        with subprocess.Popen([sys.executable, script]) as worker:
            try:
                end = time.monotonic() + 5
                with closing(sqlite3.connect(self.path)) as reader:
                    while time.monotonic() < end:
                        self.assertIsNone(worker.poll())
                        rows = reader.execute('SELECT expires FROM sessions').fetchall()
                        if len(rows) == 1:
                            self.assertGreater(rows[0][0], time.time())
                            return
                        time.sleep(0.05)
                self.fail('Expired session still present')
            finally:
                worker.terminate()
