"""Intents (design plan, Step 3): a record of exactly what a person is about
to sign, made when they click Sign and before they log in again.

The record names the person, the pull request, the commits, the versions of
the signer registry and policy in force, and each document and role ticked.
Its ID is the SHA-256 of the record (with a random salt), so the ID is the
fingerprint the design describes; with OIDC and SAML it is built into the
login request (as the nonce, or in the request's ID).  An intent expires
after 10 minutes and is used at most once: its state moves new ->
authenticated -> applying -> applied (or failed), and each step happens
only from the one before.
"""

import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone

from . import audit


@dataclass
class Intent:
    id: str
    forge_user_id: int
    record: dict
    created: float
    expires: float
    state: str
    auth: dict | None
    result: dict | None

    @property
    def expired(self):
        return time.time() > self.expires

    @property
    def items(self):
        return self.record["items"]


def canonical(record):
    """The exact text whose SHA-256 is the intent's ID."""
    return json.dumps(record, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


def create(conn, ttl_s, *, person, pull, branch_commit, items, methods):
    """Stores a new intent; returns its ID.  `items` are dicts with path,
    document, title, revision, blob, role, meaning and statement; `methods`
    the login methods the person may use for it."""
    now = time.time()
    blobs = pull.trust.current
    record = {
        "version": 1,
        "salt": secrets.token_hex(16),
        "created": datetime.fromtimestamp(now, timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"),
        "person": person.id,
        "forge_user_id": person.forge_user_id,
        "repo": pull.full_name,
        "pull": pull.number,
        "head": pull.head,
        "branch_commit": branch_commit,
        "registry": blobs[".qms/signers.yaml"],
        "policy": blobs[".qms/policy.yaml"],
        "items": items,
        "methods": methods,
    }
    intent_id = hashlib.sha256(canonical(record).encode()).hexdigest()
    conn.execute("INSERT INTO intents (id, forge_user_id, record, created, "
                 "expires, state) VALUES (?, ?, ?, ?, ?, 'new')",
                 (intent_id, person.forge_user_id, canonical(record), now,
                  now + ttl_s))
    audit.append(conn, "intent", intent=intent_id, person=person.id,
                 repo=pull.full_name, pull=pull.number, head=pull.head,
                 items=[f"{i['document']} {i['role']}" for i in items])
    return intent_id


def load(conn, intent_id):
    row = conn.execute("SELECT * FROM intents WHERE id = ?",
                       (intent_id,)).fetchone()
    if row is None:
        return None
    return Intent(row["id"], row["forge_user_id"], json.loads(row["record"]),
                  row["created"], row["expires"], row["state"],
                  json.loads(row["auth"]) if row["auth"] else None,
                  json.loads(row["result"]) if row["result"] else None)


def _move(conn, intent_id, before, after, **fields):
    sets = ", ".join(["state = ?"] + [f"{k} = ?" for k in fields])
    values = [after] + [json.dumps(v) for v in fields.values()]
    cur = conn.execute(f"UPDATE intents SET {sets} WHERE id = ? AND "
                       "state = ?", (*values, intent_id, before))
    return cur.rowcount == 1


def authenticated(conn, intent_id, auth):
    """Records the login; false if the intent was already used."""
    return _move(conn, intent_id, "new", "authenticated", auth=auth)


def claim(conn, intent_id):
    """Takes the intent for applying; false if already taken."""
    return _move(conn, intent_id, "authenticated", "applying")


def finish(conn, intent_id, ok, result):
    _move(conn, intent_id, "applying", "applied" if ok else "failed",
          result=result)
