"""The service's SQLite database, shared by the web app and the worker.

The tables:
- `queue`: work for the worker, added by webhooks;
- `sessions`: the web sessions, kept here so that logging out really ends
  one;
- `alerts`: what each check last reported to QA, so an alert is sent once
  per change rather than on every run;
- `intents`: what a person is about to sign, and how they then logged in
  (design plan, Steps 3 to 5);
- `failures`, `locks`, `totp_used`: failed logins, lockouts, and two-factor
  codes already used (Step 4);
- `auth_flows`: OIDC logins in progress at the identity provider, each
  used once;
- `saml_requests`: SAML requests in progress, each used once, holding the
  Response for the moment between its arrival and the finishing step;
- `saml_seen`: SAML assertions already accepted, so none is accepted
  twice;
- `key_requests`: login replies whose login-system key had no
  confirmation when they were pushed, and how often the confirmer was
  asked (keyconfirm.py);
- `audit`: the hash-chained audit log (audit.py).
"""

import json
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS queue (
    id INTEGER PRIMARY KEY,
    repo TEXT NOT NULL,
    job TEXT NOT NULL,
    number INTEGER,
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    data TEXT NOT NULL,
    expires REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    repo TEXT NOT NULL,
    check_name TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    problems TEXT NOT NULL,
    sent REAL NOT NULL,
    PRIMARY KEY (repo, check_name)
);
CREATE TABLE IF NOT EXISTS intents (
    id TEXT PRIMARY KEY,
    forge_user_id INTEGER NOT NULL,
    record TEXT NOT NULL,
    created REAL NOT NULL,
    expires REAL NOT NULL,
    state TEXT NOT NULL,
    auth TEXT,
    result TEXT
);
CREATE TABLE IF NOT EXISTS failures (
    id INTEGER PRIMARY KEY,
    forge_user_id INTEGER NOT NULL,
    time REAL NOT NULL,
    reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS locks (
    forge_user_id INTEGER PRIMARY KEY,
    username TEXT NOT NULL,
    until REAL NOT NULL,
    reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS totp_used (
    forge_user_id INTEGER NOT NULL,
    code_hash TEXT NOT NULL,
    used REAL NOT NULL,
    PRIMARY KEY (forge_user_id, code_hash)
);
CREATE TABLE IF NOT EXISTS auth_flows (
    state TEXT PRIMARY KEY,
    purpose TEXT NOT NULL,
    forge_user_id INTEGER NOT NULL,
    intent_id TEXT,
    nonce TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS saml_requests (
    id TEXT PRIMARY KEY,
    purpose TEXT NOT NULL,
    forge_user_id INTEGER NOT NULL,
    intent_id TEXT,
    created REAL NOT NULL,
    response TEXT
);
CREATE TABLE IF NOT EXISTS saml_seen (
    assertion_id TEXT PRIMARY KEY,
    until REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS key_requests (
    repo TEXT NOT NULL,
    reply TEXT NOT NULL,
    method TEXT NOT NULL,
    issuer TEXT NOT NULL,
    key_id TEXT,
    key_sha256 TEXT NOT NULL,
    created REAL NOT NULL,
    asked INTEGER NOT NULL,
    last_asked REAL,
    state TEXT NOT NULL,
    PRIMARY KEY (repo, reply)
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    time TEXT NOT NULL,
    event TEXT NOT NULL,
    data TEXT NOT NULL,
    prev TEXT NOT NULL,
    hash TEXT NOT NULL
);
"""


def connect(path):
    conn = sqlite3.connect(str(path), timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.executescript(SCHEMA)
    return conn


# --- the work queue ---------------------------------------------------------

def enqueue(conn, repo, job, number=None):
    conn.execute("INSERT INTO queue (repo, job, number, created) "
                 "VALUES (?, ?, ?, ?)", (repo, job, number, time.time()))


def take_jobs(conn):
    """Removes and returns the queued jobs, each (repo, job, number) once."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        rows = conn.execute("SELECT id, repo, job, number FROM queue "
                            "ORDER BY id").fetchall()
        if rows:
            conn.execute("DELETE FROM queue WHERE id <= ?", (rows[-1]["id"],))
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    jobs = []
    for r in rows:
        job = (r["repo"], r["job"], r["number"])
        if job not in jobs:
            jobs.append(job)
    return jobs


# --- sessions ---------------------------------------------------------------

def load_session(conn, sid):
    row = conn.execute("SELECT data, expires FROM sessions WHERE id = ?",
                       (sid,)).fetchone()
    if row is None or row["expires"] < time.time():
        return None
    return json.loads(row["data"]), row["expires"]


def save_session(conn, sid, data, expires):
    conn.execute("INSERT INTO sessions (id, data, expires) VALUES (?, ?, ?) "
                 "ON CONFLICT(id) DO UPDATE SET data = excluded.data, "
                 "expires = excluded.expires",
                 (sid, json.dumps(data), expires))


def delete_session(conn, sid):
    conn.execute("DELETE FROM sessions WHERE id = ?", (sid,))


def delete_expired_sessions(conn):
    conn.execute("DELETE FROM sessions WHERE expires < ?", (time.time(),))


# --- alerts -----------------------------------------------------------------

def last_alert(conn, repo, check_name):
    row = conn.execute("SELECT fingerprint, problems FROM alerts "
                       "WHERE repo = ? AND check_name = ?",
                       (repo, check_name)).fetchone()
    if row is None:
        return None, []
    return row["fingerprint"], json.loads(row["problems"])


def record_alert(conn, repo, check_name, fingerprint, problems):
    conn.execute("INSERT INTO alerts (repo, check_name, fingerprint, "
                 "problems, sent) VALUES (?, ?, ?, ?, ?) "
                 "ON CONFLICT(repo, check_name) DO UPDATE SET "
                 "fingerprint = excluded.fingerprint, "
                 "problems = excluded.problems, sent = excluded.sent",
                 (repo, check_name, fingerprint, json.dumps(problems),
                  time.time()))
