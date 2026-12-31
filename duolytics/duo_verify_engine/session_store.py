"""SQLite storage shared by verification requests and the expiry worker."""
import os
import sqlite3
import time
from contextlib import contextmanager

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'sessions.sqlite')


@contextmanager
def db():
    con = sqlite3.connect(DB, timeout=5)
    con.row_factory = sqlite3.Row
    con.execute('PRAGMA busy_timeout=5000')
    con.execute('PRAGMA secure_delete=ON')
    try:
        con.execute('BEGIN IMMEDIATE')
        con.execute('CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, token TEXT UNIQUE NOT NULL, site INTEGER, origin TEXT NOT NULL, callback TEXT NOT NULL, status TEXT NOT NULL, sequence TEXT NOT NULL, stage INTEGER NOT NULL, tries INTEGER NOT NULL, issued REAL NOT NULL, expires REAL NOT NULL, hashes TEXT NOT NULL, consumed INTEGER DEFAULT 0)')
        cols={r[1] for r in con.execute('PRAGMA table_info(sessions)')}
        for name,definition in [('project_public',"TEXT NOT NULL DEFAULT ''"),('service_name',"TEXT NOT NULL DEFAULT ''"),('started','INTEGER NOT NULL DEFAULT 1')]:
            if name not in cols:
                con.execute('ALTER TABLE sessions ADD COLUMN '+name+' '+definition)
        con.execute('CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires)')
        con.execute('CREATE TABLE IF NOT EXISTS limits (scope TEXT, bucket INTEGER, count INTEGER, PRIMARY KEY(scope,bucket))')
        now = time.time()
        con.execute('DELETE FROM sessions WHERE expires<=?', (now,))
        con.execute('DELETE FROM limits WHERE bucket<?', (int(now//60)-1,))
        con.commit()
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def cleanup_forever():
    while True:
        try:
            with db() as con:
                deadline = con.execute('SELECT MIN(expires) FROM sessions').fetchone()[0]
        except sqlite3.OperationalError as exc:
            if exc.sqlite_errorcode not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise
            time.sleep(1)
            continue
        # New sessions last 900 seconds. Recheck at least once a minute to
        # discover new rows and clock adjustments, without holding any lock.
        delay = 60 if deadline is None else min(60, deadline - time.time())
        if delay > 0:
            time.sleep(delay)


if __name__ == '__main__':
    os.umask(0o077)
    cleanup_forever()
