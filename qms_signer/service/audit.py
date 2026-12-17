"""The audit log (design plan, *The audit log*).

One entry per event, each carrying the hash of the entry before it:

    hash = sha256(prev || canonical JSON of {id, time, event, data})

so editing or deleting an entry breaks the chain from that point on.  The
first entry's `prev` is 64 zeros.  A chain proves something only when
someone else holds a recent hash; the daily timestamped anchor (milestone
M7) provides that.

Passwords, codes and tokens are never written here.
"""

import hashlib
import json
from datetime import datetime, timezone

GENESIS = "0" * 64

EVENTS = {
    "identify", "intent", "reauth.ok", "reauth.fail", "lockout", "unlock",
    "signature.created", "signature.unverified", "table.filled",
    "push.fail", "push.unconfirmed", "anomaly.tag_missing",
    "anomaly.tag_changed", "anomaly.unsigned_on_main",
    "anomaly.table_mismatch", "anchor", "forgejo.audit", "backup",
    "export", "login_key.asked", "login_key.confirmed",
    "login_key.unconfirmed", "login_key.asked_again",
}


def canonical(entry_id, time, event, data):
    return json.dumps({"id": entry_id, "time": time, "event": event,
                       "data": data}, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


def entry_hash(prev, entry_id, time, event, data):
    text = prev + canonical(entry_id, time, event, data)
    return hashlib.sha256(text.encode()).hexdigest()


def append(conn, event, **data):
    """Adds one entry; returns its hash.  Safe with several processes: the
    insert happens in one immediate transaction."""
    if event not in EVENTS:
        raise ValueError(f"unknown audit event {event!r}")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    conn.execute("BEGIN IMMEDIATE")
    try:
        last = conn.execute("SELECT id, hash FROM audit ORDER BY id DESC "
                            "LIMIT 1").fetchone()
        entry_id = (last["id"] + 1) if last else 1
        prev = last["hash"] if last else GENESIS
        digest = entry_hash(prev, entry_id, now, event, data)
        conn.execute("INSERT INTO audit (id, time, event, data, prev, hash) "
                     "VALUES (?, ?, ?, ?, ?, ?)",
                     (entry_id, now, event,
                      json.dumps(data, sort_keys=True), prev, digest))
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    return digest


def entries(conn):
    for row in conn.execute("SELECT * FROM audit ORDER BY id"):
        yield {"id": row["id"], "time": row["time"], "event": row["event"],
               "data": json.loads(row["data"]), "prev": row["prev"],
               "hash": row["hash"]}


def verify(conn):
    """Problems with the chain, or an empty list.  Returns (problems, the
    number of entries, the hash of the last one)."""
    problems = []
    prev = GENESIS
    count = 0
    expected_id = 1
    for e in entries(conn):
        count += 1
        if e["id"] != expected_id:
            problems.append(f"entry {expected_id} is missing (next is "
                            f"{e['id']})")
            expected_id = e["id"]
        if e["prev"] != prev:
            problems.append(f"entry {e['id']} does not follow the entry "
                            "before it")
        digest = entry_hash(e["prev"], e["id"], e["time"], e["event"],
                            e["data"])
        if digest != e["hash"]:
            problems.append(f"entry {e['id']} has been changed")
        prev = e["hash"]
        expected_id += 1
    return problems, count, prev
