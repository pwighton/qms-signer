"""Asking for a login-system key to be confirmed, and watching for it.

The service cannot confirm the login system's keys itself (see
core/loginkeys.py); the confirmer does, in a workflow of a repository the
service's bot can start but not read or change.  When a signing pushes a
reply signed by a key that has no confirmation, the service starts that
workflow with the reply's hash.  The request is only a nudge: the workflow
checks everything itself, and a signature counts only once the
confirmation exists.

Each reply pushed is a row of `key_requests`, confirmed at once if its key
already has a confirmation.  For the others the worker asks again after the
delays in `[confirm] retry_after_s`, and gives up `give_up_after_s` after
the last try.  QA is emailed either way: when a new key is confirmed, so
that QA knows a change of keys at the login system was handled, and when
one could not be.
"""

import logging
import time

from ..core import loginevidence, loginkeys
from ..core.errors import FormatError, QmsError
from ..core.tagformat import format_time
from . import audit, evidence

log = logging.getLogger(__name__)


def reply_key(state_dir, ev, xmlsec_binary=None):
    """(key ID, key DER) of the login-system key that signed a reply, from
    the keys the service fetched and kept when it checked the login."""
    stored = evidence.load(state_dir, ev.method, ev.reply_sha256)
    if ev.method == "oidc":
        token = loginkeys.parse_id_token(ev.reply)
        for jwk in (stored.get("jwks") or {}).get("keys") or []:
            if token.key_id and jwk.get("kid") != token.key_id:
                continue
            try:
                der = loginkeys.jwk_to_der(jwk)
            except FormatError:
                continue
            if loginkeys.verify_id_token(token,
                                         loginkeys.pem(der, "PUBLIC KEY")):
                return token.key_id, der
    else:
        from ..confirm import saml_certificates
        from .auth import saml
        for der in saml_certificates(stored["idp_metadata"],
                                     stored["issuer"]):
            if not saml.check_stored(ev, stored["issuer"], der,
                                     xmlsec_binary):
                return None, der
    raise QmsError("none of the login system's keys as stored verifies the "
                   "reply")


def _config(mirror):
    from .reconcile import load_trusted
    trust, config, errors = load_trusted(mirror.repo, mirror.branch_ref,
                                         mirror.cfg.pins)
    if config is None:
        raise QmsError("; ".join(errors))
    return trust, config


def _confirmed(mirror, method, sha256):
    _, config = _config(mirror)
    return loginkeys.confirmed(mirror.repo, method, sha256,
                               config.allowed_signers, config.tsa_roots)


def _ask(svc, conn, row, now=None):
    """Starts the confirming workflow for one reply; True if Forgejo took
    the request."""
    cc = svc.cfg.confirm
    try:
        svc.forgejo.dispatch_workflow(
            cc.repository, cc.workflow, cc.ref,
            {"repository": row["repo"], "reply": row["reply"]})
        ok, error = True, None
    except QmsError as e:
        ok, error = False, str(e)[:300]
        log.error("%s: could not start the confirming workflow: %s",
                  row["repo"], e)
    conn.execute("UPDATE key_requests SET asked = asked + 1, last_asked = ? "
                 "WHERE repo = ? AND reply = ?",
                 (now or time.time(), row["repo"], row["reply"]))
    if row["asked"] == 0 or not ok:
        audit.append(conn, "login_key.asked", repo=row["repo"],
                     reply=row["reply"], method=row["method"],
                     key=row["key_sha256"], workflow=f"{cc.repository}: "
                     f"{cc.workflow}", started=ok, error=error)
    return ok


def note(svc, conn, full, reply_sha256):
    """After a signing pushed a reply: if its key has no confirmation yet,
    records a request and asks for the first time.  Returns "confirmed",
    "asked" or "off" (no `[confirm]` section)."""
    if svc.cfg.confirm is None:
        return "off"
    mirror = svc.mirrors[full]
    with mirror.lock():
        ev = loginevidence.load(mirror.repo, reply_sha256)
        saml_cfg = svc.cfg.auth.saml
        key_id, der = reply_key(svc.cfg.state_dir, ev,
                                saml_cfg and saml_cfg.xmlsec_binary)
        sha256 = loginkeys.key_sha256(der)
        mirror.sync_login_keys()
        state = "confirmed" if _confirmed(mirror, ev.method, sha256) \
            else "pending"
    stored = evidence.load(svc.cfg.state_dir, ev.method, reply_sha256)
    conn.execute(
        "INSERT OR IGNORE INTO key_requests (repo, reply, method, issuer, "
        "key_id, key_sha256, created, asked, state) VALUES (?, ?, ?, ?, ?, "
        "?, ?, 0, ?)",
        (full, reply_sha256, ev.method, stored.get("issuer", ""), key_id,
         sha256, time.time(), state))
    row = conn.execute("SELECT * FROM key_requests WHERE repo = ? AND "
                       "reply = ?", (full, reply_sha256)).fetchone()
    if row["state"] != "pending":
        return "confirmed"
    if row["asked"] == 0:
        _ask(svc, conn, row)
    return "asked"


def _note_missed(svc, conn):
    """Replies in the repositories that have no row yet: a signing whose
    own call of `note` failed."""
    for full, mirror in svc.mirrors.items():
        known = {r["reply"] for r in conn.execute(
            "SELECT reply FROM key_requests WHERE repo = ?", (full,))}
        if not (mirror.path / "HEAD").exists():
            continue
        for ref in mirror.repo.for_each_ref(loginevidence.PREFIX):
            reply = ref.name.removeprefix(loginevidence.PREFIX)
            if reply in known:
                continue
            try:
                note(svc, conn, full, reply)
            except (QmsError, OSError, ValueError, KeyError) as e:
                log.error("%s: ev/%s: the confirmer was not asked: %s",
                          full, reply, e)


def _tell_qa(svc, subject, lines):
    try:
        svc.notifier.send(svc.cfg.notify.qa, subject, "\n".join(lines))
    except OSError as e:
        log.error("email not sent (%s): %s", subject, e)


def _done(svc, conn, row, found):
    rec = found.record
    conn.execute("UPDATE key_requests SET state = 'confirmed' WHERE repo = ? "
                 "AND key_sha256 = ? AND state != 'confirmed'",
                 (row["repo"], row["key_sha256"]))
    audit.append(conn, "login_key.confirmed", repo=row["repo"],
                 method=row["method"], issuer=rec.issuer, key=rec.sha256,
                 key_id=rec.key_id, tag=found.tag,
                 time=format_time(found.gen_time),
                 confirmer_key=rec.confirmer_key)
    earlier = [r for r in svc.mirrors[row["repo"]].repo.for_each_ref(
        f"{loginkeys.PREFIX}{row['method']}/")
        if not r.name.endswith(rec.sha256)]
    what = ("The login system has a new signing key" if earlier else
            "The login system's signing key was recorded for the first time")
    _tell_qa(svc, "qms-signer: the login system's signing key "
             + ("changed and was confirmed" if earlier else "was confirmed"),
             [f"{what}, and it was confirmed.  No action is needed: this "
              "is how a change of keys at the login system is meant to go, "
              "and signatures made with the new key count.", "",
              f"Repository: {row['repo']}",
              f"Login system: {rec.issuer} ({row['method'].upper()})",
              f"Key ID: {rec.key_id or 'none'}",
              f"Key SHA-256: {rec.sha256}",
              f"Published at: {rec.source}",
              f"Confirmed at: {format_time(found.gen_time)} (the TSA's "
              "time)",
              f"Confirmer's key: {rec.confirmer_key}",
              f"Record: the tag {found.tag}", "",
              "The confirmer, run by the forge's administrator, fetched "
              "the key from the login system itself and checked that it "
              "verifies a login reply.  If the login system was not "
              "expected to change its keys, ask IT."])


def _gave_up(svc, conn, row):
    cc = svc.cfg.confirm
    conn.execute("UPDATE key_requests SET state = 'unconfirmed' WHERE "
                 "repo = ? AND reply = ?", (row["repo"], row["reply"]))
    audit.append(conn, "login_key.unconfirmed", repo=row["repo"],
                 reply=row["reply"], method=row["method"],
                 key=row["key_sha256"], asked=row["asked"])
    _tell_qa(svc, "qms-signer: a login could NOT be confirmed",
             ["A signature was made with the institution login, but the "
              "key that signed the login system's reply has not been "
              f"confirmed after {row['asked']} requests.  The signatures "
              "made at that login do not count.", "",
              f"Repository: {row['repo']}",
              f"Login system: {row['issuer']} ({row['method'].upper()})",
              f"Key ID: {row['key_id'] or 'none'}",
              f"Key SHA-256: {row['key_sha256']}",
              f"Login evidence: the tag ev/{row['reply']}", "",
              f"What to do: ask the forge's administrator to look at the "
              f"runs of the workflow {cc.workflow} in {cc.repository}.",
              "- If the workflow or its runner was not running, the "
              "administrator starts it again.  Whoever runs qms-signer "
              "then runs `qms-signer confirm-keys`, which asks again; the "
              "signatures count once the key is confirmed.  If the login "
              "system has changed its key in the meantime, the key can no "
              "longer be confirmed: the document then needs a new commit "
              "(any change to its text) and is signed again.",
              "- If a run says the reply does not verify with any key the "
              "login system publishes, treat it as a suspected misuse of a "
              "signature and report it to IT security: the reply did not "
              "come from the login system, or the login system withdrew "
              "the key."])


def pending(conn):
    """How many requests are waiting for the confirmer."""
    return conn.execute("SELECT COUNT(*) FROM key_requests WHERE state = "
                        "'pending'").fetchone()[0]


def ask_again(svc, conn, now=None):
    """Reopens the requests given up on (`qms-signer confirm-keys`), so
    the next sweep asks the confirmer about them again.  Returns how many
    were reopened."""
    cur = conn.execute(
        "UPDATE key_requests SET state = 'pending', asked = 0, created = ? "
        "WHERE state = 'unconfirmed'", (now or time.time(),))
    if cur.rowcount:
        audit.append(conn, "login_key.asked_again", requests=cur.rowcount)
    return cur.rowcount


def sweep(svc, conn, now=None):
    """The worker's look at the requests still open: records the ones now
    confirmed, asks again where a retry is due, and gives up on the rest.
    A request given up on is still watched, in case its key is confirmed
    later.  Returns the number still pending."""
    cc = svc.cfg.confirm
    if cc is None:
        return 0
    now = now or time.time()
    _note_missed(svc, conn)
    rows = conn.execute("SELECT * FROM key_requests WHERE state != "
                        "'confirmed' ORDER BY created").fetchall()
    synced = set()
    pending = 0
    for row in rows:
        mirror = svc.mirrors.get(row["repo"])
        if mirror is None:
            continue
        current = conn.execute(
            "SELECT state, asked, last_asked FROM key_requests WHERE "
            "repo = ? AND reply = ?", (row["repo"], row["reply"])).fetchone()
        if current["state"] == "confirmed":
            continue  # with an earlier row for the same key
        with mirror.lock():
            if row["repo"] not in synced:
                mirror.sync_login_keys()
                synced.add(row["repo"])
            found = _confirmed(mirror, row["method"], row["key_sha256"])
        if found:
            _done(svc, conn, row, found)
            continue
        if current["state"] != "pending":
            continue
        asked = current["asked"]
        if asked < len(cc.retry_after_s):
            if now >= row["created"] + cc.retry_after_s[asked]:
                _ask(svc, conn, {**dict(row), "asked": asked}, now)
            pending += 1
        elif now >= (current["last_asked"] or row["created"]) + (
                cc.give_up_after_s):
            _gave_up(svc, conn, {**dict(row), "asked": asked})
        else:
            pending += 1
    return pending
