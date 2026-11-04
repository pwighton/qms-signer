"""The audit log's anchor (design plan, *The audit log*): a copy of the
latest entry's fingerprint, kept where the server's administrator cannot
change it.

The anchor record states the number and fingerprint of the latest entry.
The TSA timestamps the record, which is stored as a blob; an annotated tag
`audit/<date>` on it carries the token and is signed with the service's
key, like a signature tag.  It is pushed to every repository the service
looks after, where only the bot may create `audit/` tags, and emailed to
QA.  Rewriting any entry up to that one then no longer matches the copies,
and `audit-verify` says so.

The worker makes one at most every `[audit] anchor_interval_days`, and
with `anchor_only_with_activity`, only when entries other than this
housekeeping (anchors, backups, Forgejo settings checks) have been added
since the last.
"""

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .. import __version__
from ..core import sshsig, tsa
from ..core.errors import FormatError, QmsError, ToolError
from ..core.tagformat import (build_tag_payload, format_time,
                              format_token_message, parse_tag_object,
                              parse_time, parse_token_message)
from . import audit

log = logging.getLogger(__name__)

PREFIX = "refs/tags/audit/"
RECORD_KEYS = ("QMS-Audit-Anchor", "Entry", "Hash", "Made-At", "Service")
HOUSEKEEPING = frozenset({"anchor", "forgejo.audit", "backup"})


class AnchorError(Exception):
    """No anchor was made; the message says why."""


@dataclass
class Anchor:
    """An `audit/<date>` tag as found in a repository."""
    tag: str
    entry: int
    hash: str
    made_at: datetime
    gen_time: datetime | None = None
    problems: list = field(default_factory=list)


def record_text(entry, entry_hash, made_at, service_key):
    return (f"QMS-Audit-Anchor: 1\nEntry: {entry}\nHash: {entry_hash}\n"
            f"Made-At: {format_time(made_at)}\n"
            f"Service: qms-signer {__version__}; key={service_key}\n")


def parse_record(data):
    lines = data.decode("utf-8").splitlines()
    values = {}
    for line in lines:
        key, sep, value = line.partition(": ")
        if not sep or key in values:
            raise FormatError(f"anchor record line {line!r}")
        values[key] = value
    if tuple(values) != RECORD_KEYS or values["QMS-Audit-Anchor"] != "1":
        raise FormatError("not an audit anchor record")
    if not values["Entry"].isdigit() or len(values["Hash"]) != 64:
        raise FormatError("anchor record has a bad entry or hash")
    return (int(values["Entry"]), values["Hash"],
            parse_time(values["Made-At"], "Made-At"))


# --- when ------------------------------------------------------------------

def latest(conn):
    """The latest entry: (id, hash), or None if the log is empty."""
    row = conn.execute("SELECT id, hash FROM audit ORDER BY id DESC "
                       "LIMIT 1").fetchone()
    return (row["id"], row["hash"]) if row else None


def last_anchor(conn):
    """The latest anchor event's data, or None."""
    row = conn.execute("SELECT data FROM audit WHERE event = 'anchor' "
                       "ORDER BY id DESC LIMIT 1").fetchone()
    return json.loads(row["data"]) if row else None


def due(conn, settings, today):
    """Whether the worker should anchor today (a date, UTC)."""
    if settings.interval_days == 0 or latest(conn) is None:
        return False
    last = last_anchor(conn)
    since = last["entry"] if last else 0
    if last:
        made = datetime.fromisoformat(last["date"]).date()
        if (today - made).days < settings.interval_days:
            return False
    if not settings.only_with_activity:
        return True
    marks = ",".join("?" * len(HOUSEKEEPING))
    return conn.execute(
        f"SELECT 1 FROM audit WHERE id > ? AND event NOT IN ({marks}) "
        "LIMIT 1", (since, *sorted(HOUSEKEEPING))).fetchone() is not None


# --- making one -------------------------------------------------------------

def _timestamp(urls, data):
    errors = []
    for url in urls:
        try:
            return tsa.request_token(url, data)
        except (OSError, ToolError) as e:
            errors.append(f"{url}: {e}")
    raise AnchorError("the timestamping authority could not be reached ("
                      + "; ".join(errors or ["none configured"]) + ")")


def make(svc, conn, now=None):
    """Anchors the latest entry now; returns the anchor event's data."""
    cfg = svc.cfg
    head = latest(conn)
    if head is None:
        raise AnchorError("the audit log is empty")
    if not svc.mirrors:
        raise AnchorError("no repositories are configured yet, so there is "
                          "nowhere to keep an anchor")
    if not cfg.signing.key_file:
        raise AnchorError("the service has no signing key configured")
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    name = f"audit/{now.date().isoformat()}"
    key = cfg.signing.key_file
    service_key = sshsig.fingerprint(key.with_name(key.name + ".pub"))
    record = record_text(head[0], head[1], now, service_key).encode()
    token = _timestamp(cfg.tsa_urls, record)
    gen_time = tsa.token_info(token).gen_time
    pushed, failed = [], []
    for full, mirror in svc.mirrors.items():
        with mirror.lock():
            mirror.ensure()
            repo = mirror.repo
            if repo.ref(f"refs/tags/{name}"):
                failed.append(f"{full}: {name} exists already")
                continue
            blob = repo.write_blob(record)
            payload = build_tag_payload(blob, "blob", name,
                                        cfg.signing.tagger, now,
                                        format_token_message(token))
            oid = repo.mktag(payload + sshsig.sign(payload, key))
            try:
                repo.run("push", "--quiet", mirror.remote_url,
                         f"{oid}:refs/tags/{name}")
            except ToolError as e:
                failed.append(f"{full}: {str(e)[:300]}")
                continue
            repo.update_ref(f"refs/tags/{name}", oid)
            pushed.append(full)
    if not pushed:
        raise AnchorError("the anchor could not be pushed: "
                          + "; ".join(failed))
    data = {"date": now.date().isoformat(), "tag": name, "entry": head[0],
            "hash": head[1], "tsa_time": format_time(gen_time),
            "repos": pushed, "failed": failed}
    audit.append(conn, "anchor", **data)
    body = [f"qms-signer anchored its audit log on {data['date']}.", "",
            f"Entry: {head[0]}", f"Fingerprint: {head[1]}",
            f"Timestamped by the TSA at: {data['tsa_time']}",
            f"Tag: {name}, in {', '.join(pushed)}", "",
            "Keep this email.  It is one of the copies that show the log "
            "has not been rewritten up to this entry; `qms-signer "
            "audit-verify` compares the log with the anchors."]
    if failed:
        body += ["", "Not pushed to: " + "; ".join(failed)]
    try:
        svc.notifier.send(cfg.notify.qa, "qms-signer: audit log anchored "
                          f"({data['date']})", "\n".join(body))
    except OSError as e:
        log.error("anchor email not sent: %s", e)
    return data


def run_if_due(svc, conn):
    """The worker's daily look: anchors if `[audit]` says it is due.  With
    no repositories yet there is nowhere to keep one; the first anchor
    after a [[repo]] is added covers the log from its start."""
    if not svc.mirrors or not due(conn, svc.cfg.anchor,
                                  datetime.now(timezone.utc).date()):
        return None
    try:
        return make(svc, conn)
    except AnchorError as e:
        log.error("audit log not anchored: %s", e)
        return None


# --- checking ---------------------------------------------------------------

def read(repo, ref, allowed_signers, tsa_roots):
    """An anchor tag, with any problems found checking it."""
    name = ref.removeprefix("refs/tags/")
    tag = parse_tag_object(repo.run("cat-file", "tag", ref))
    record = repo.cat_blob(tag.object)
    entry, entry_hash, made_at = parse_record(record)
    anchor = Anchor(name, entry, entry_hash, made_at)
    try:
        token = parse_token_message(tag.message)
    except FormatError as e:
        anchor.problems.append(str(e))
        return anchor
    anchor.gen_time = tsa.token_info(token).gen_time
    if not tsa.verify_token(token, record, tsa_roots, anchor.gen_time).ok:
        anchor.problems.append("the timestamp token does not verify")
    if tag.signature is None:
        anchor.problems.append("the tag is not signed")
    elif not sshsig.verify(tag.payload, tag.signature, allowed_signers,
                           anchor.gen_time).ok:
        anchor.problems.append("the service's signature does not verify")
    return anchor


def check(conn, anchors):
    """Compares the log with the anchors; returns problems."""
    problems = []
    for a in anchors:
        row = conn.execute("SELECT hash FROM audit WHERE id = ?",
                           (a.entry,)).fetchone()
        if row is None:
            problems.append(f"{a.tag}: entry {a.entry} is missing from the "
                            "log")
        elif row["hash"] != a.hash:
            problems.append(f"{a.tag}: entry {a.entry} no longer matches "
                            "the anchored fingerprint")
        problems += [f"{a.tag}: {p}" for p in a.problems]
    return problems


def since_latest(conn, anchors):
    """The latest anchor (or None) and how many entries came after it."""
    if not anchors:
        return None, conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
    newest = max(anchors, key=lambda a: a.entry)
    count = conn.execute("SELECT COUNT(*) FROM audit WHERE id > ?",
                         (newest.entry,)).fetchone()[0]
    return newest, count


def collect(svc, notes=None):
    """Every `audit/` tag, read once even if several repositories hold it,
    with problems if they disagree.  Fetched from Forgejo first; if it
    cannot be reached, the service's own copies are used, with a note."""
    from .forgejo import ForgejoError
    from .reconcile import load_trusted
    notes = [] if notes is None else notes
    found = {}
    for full, mirror in svc.mirrors.items():
        with mirror.lock():
            try:
                mirror.fetch_branch()
                mirror.sync_tags()
            except (ToolError, ForgejoError) as e:
                notes.append(f"{full}: Forgejo could not be reached, so the "
                             f"anchors in the service's copy were used "
                             f"({str(e)[:200]})")
            if not (mirror.path / "HEAD").exists() or not mirror.repo.ref(
                    mirror.branch_ref):
                continue  # no copy yet, so no anchors to read
            trust, config, errors = load_trusted(
                mirror.repo, mirror.branch_ref, mirror.cfg.pins)
            if config is None:
                raise QmsError(f"{full}: " + "; ".join(errors))
            for ref in mirror.repo.for_each_ref(PREFIX):
                a = read(mirror.repo, ref.name,
                         config.allowed_signers, config.tsa_roots)
                seen = found.setdefault(a.tag, a)
                if (seen.entry, seen.hash) != (a.entry, a.hash):
                    seen.problems.append(f"differs in {full}")
    return list(found.values())
