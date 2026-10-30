"""What every re-authentication method shares (design plan,
*Re-authentication methods*): failures, lockout, and the result a method
hands to the apply step.

Five failures within 15 minutes lock the person out of signing for 30
minutes, and QA and IT security are alerted (11.300(d)).  Failures are
counted per Forgejo account, the identity the session was opened with.
Passwords and codes are never stored or logged.
"""

import time
from dataclasses import asdict, dataclass

from .. import audit


@dataclass
class AuthResult:
    """What a successful re-authentication establishes, as the signature
    record's Auth-* fields will state it."""
    method: str
    subject: str
    time: float  # epoch seconds
    evidence: str

    def to_json(self):
        return asdict(self)


class AuthFailure(Exception):
    """A failed re-authentication.  `message` is shown to the person;
    `reason` goes to the audit log; `counts` says whether it counts towards
    lockout; `alert` whether QA and IT security are told at once (someone
    else's login at a person's signing), with `details` as (label, value)
    lines for that email."""

    def __init__(self, message, reason, counts=True, alert=False,
                 details=()):
        super().__init__(message)
        self.message = message
        self.reason = reason
        self.counts = counts
        self.alert = alert
        self.details = details


def locked_until(conn, forge_user_id):
    row = conn.execute("SELECT until FROM locks WHERE forge_user_id = ?",
                       (forge_user_id,)).fetchone()
    if row and row["until"] > time.time():
        return row["until"]
    return None


def record_failure(conn, auth_cfg, forge_user_id, username, reason):
    """Counts a failure; returns True if it locked the person out."""
    now = time.time()
    conn.execute("INSERT INTO failures (forge_user_id, time, reason) "
                 "VALUES (?, ?, ?)", (forge_user_id, now, reason))
    recent = conn.execute(
        "SELECT COUNT(*) FROM failures WHERE forge_user_id = ? AND time > ?",
        (forge_user_id, now - auth_cfg.failure_window_s)).fetchone()[0]
    if recent >= auth_cfg.max_failures and not locked_until(conn,
                                                            forge_user_id):
        conn.execute("INSERT INTO locks (forge_user_id, username, until, "
                     "reason) VALUES (?, ?, ?, ?) ON CONFLICT(forge_user_id) "
                     "DO UPDATE SET until = excluded.until, "
                     "reason = excluded.reason",
                     (forge_user_id, username, now + auth_cfg.lockout_s,
                      f"{recent} failures within "
                      f"{auth_cfg.failure_window_s // 60} minutes"))
        return True
    return False


def unlock(conn, username, by):
    """Ends a lockout early (QA's decision) and clears the failures that led
    to it.  Returns False if the person was not locked."""
    row = conn.execute("SELECT forge_user_id FROM locks WHERE username = ?",
                       (username,)).fetchone()
    if row is None:
        return False
    uid = row["forge_user_id"]
    conn.execute("DELETE FROM locks WHERE forge_user_id = ?", (uid,))
    conn.execute("DELETE FROM failures WHERE forge_user_id = ?", (uid,))
    audit.append(conn, "unlock", forge_user_id=uid, username=username, by=by)
    return True
