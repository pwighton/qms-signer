"""The checks behind the commit status and the bot comment (design plan,
Step 1), and the checks of the controlled branch (Step 8).

For a pull request the service:
1. takes the policy, registry, keys and TSA roots in force on the
   controlled branch, by the trust chain from the genesis pins, never from
   the pull request;
2. finds the controlled documents the pull request changes, compared with
   its merge base;
3. checks each one's signatures for its canonical form, and works out which
   rows are filled;
4. reports the result as the `qms/signatures` status, and in a new bot
   comment whenever the state has changed.

The status is *failure* when something is wrong (a document that cannot be
read or signed, an invalid signature, a deleted or renamed controlled
document), *pending* while signatures are missing or the tables are not yet
filled in, and *success* when every row is signed and every table shows
exactly what the signatures give.  A signature made with the institution
login counts only once the login system's key is confirmed
(core/logincheck.py); until then it is *waiting*, and the status is
*pending*.  A pull request that changes no
controlled document is *success* at once, and gets no comment.
"""

import base64
import hashlib
import json
import re
from dataclasses import dataclass, field

from ..core import textcheck
from ..core.docparse import (CONFIG_FILES, CONFIG_KIND, config_document,
                             parse_document)
from ..core.errors import DocumentError, PolicyError
from ..core.report import md
from ..core.trust import build_chain
from ..core.verify import Verifier, load_config, verify_ref

STATUS_CONTEXT = "qms/signatures"
MARKER = "qms-signer:state"
_MARKER_RE = re.compile(r"<!-- " + re.escape(MARKER)
                        + r" v1 ([0-9a-f]{16}) ([A-Za-z0-9+/=]+) -->")
RETIREMENT = ("deleting or renaming a controlled document needs the "
              "retirement procedure, which this version does not support")


@dataclass
class DocState:
    path: str
    kind: str
    content: bytes | None = None  # the file at the pull request's head
    document: object = None  # docparse.Document
    result: object = None  # verify.DocumentResult
    problems: list[str] = field(default_factory=list)
    findings: list = field(default_factory=list)  # textcheck.Finding
    # Signatures (verify.SignatureResult) that will count once the login
    # system's key is confirmed.
    waiting: list = field(default_factory=list)

    @property
    def label(self):
        return self.document.doc_id if self.document else self.path

    @property
    def title(self):
        return self.document.title if self.document else None

    @property
    def rows(self):
        return self.result.rows if self.result else []

    @property
    def total(self):
        return len(self.rows)

    @property
    def signed(self):
        return sum(1 for r in self.rows if r.filled_by)

    @property
    def complete(self):
        return bool(self.result and self.result.complete
                    and not self.problems)

    def signature(self, tag):
        for s in self.result.signatures if self.result else []:
            if s.tag == tag:
                return s
        return None


@dataclass
class PullState:
    full_name: str
    number: int
    head: str | None = None
    base: str | None = None
    problems: list[str] = field(default_factory=list)
    documents: list[DocState] = field(default_factory=list)
    config: object = None  # verify.Config in force on the branch
    trust: object = None

    @property
    def total(self):
        return sum(d.total for d in self.documents)

    @property
    def signed(self):
        return sum(d.signed for d in self.documents)

    @property
    def waiting(self):
        return sum(len(d.waiting) for d in self.documents)

    @property
    def has_problems(self):
        return bool(self.problems or any(d.problems
                                         for d in self.documents))

    @property
    def state(self):
        if self.has_problems:
            return "failure"
        if all(d.complete for d in self.documents):
            return "success"
        return "pending"

    @property
    def description(self):
        if self.has_problems:
            return "Problems found; see the qms-signer comment"
        if not self.documents:
            return "No controlled documents changed"
        if self.state == "success":
            return f"All {self.total} signatures; tables filled in"
        if self.signed == self.total:
            return (f"All {self.total} signatures; waiting for the "
                    "Approvals tables to be filled in")
        if self.waiting:
            return (f"{self.signed} of {self.total} signatures; "
                    f"{self.waiting} more waiting for the login system's "
                    "key to be confirmed")
        return f"{self.signed} of {self.total} signatures"

    def person_name(self, person_id):
        if self.config:
            person = self.config.registry.people.get(person_id)
            if person:
                return person.legal_name
        return person_id


# --- evaluating a pull request ----------------------------------------------

def load_trusted(repo, branch_ref, pins):
    """The trust chain and the configuration in force on the branch."""
    trust = build_chain(repo, branch_ref, pins)
    if trust.errors:
        return trust, None, [f"the trust chain of the .qms/ files is "
                             f"broken: {e}" for e in trust.errors]
    config, errors = load_config(repo, trust.current)
    return trust, config, [f"the .qms/ files in force are unusable: {e}"
                           for e in errors]


def _ids_at(repo, tree, policy, skip):
    """Document ID -> paths, for the controlled documents in a tree."""
    ids = {}
    for path, entry in tree.items():
        if path in skip or path in CONFIG_FILES:
            continue
        try:
            if policy.kind_for_path(path) is None:
                continue
            doc = parse_document(path, repo.cat_blob(entry.oid))
        except (DocumentError, PolicyError):
            continue
        ids.setdefault(doc.doc_id, []).append(path)
    return ids


def evaluate_pull(mirror, number, head):
    """The signature state of a pull request whose head is in the mirror."""
    repo = mirror.repo
    state = PullState(mirror.cfg.full_name, number, head=head)
    trust, config, errors = load_trusted(repo, mirror.branch_ref,
                                         mirror.cfg.pins)
    state.trust, state.config = trust, config
    if errors:
        state.problems += errors
        return state
    branch = repo.rev_parse_commit(mirror.branch_ref)
    state.base = repo.merge_base(branch, head)
    if state.base is None:
        state.problems.append(f"the pull request shares no history with "
                              f"{mirror.cfg.branch}")
        return state
    tree = {e.path: e for e in repo.ls_tree(head) if e.type == "blob"}
    verifier = Verifier(repo, trust, config)
    policy = config.policy
    changed = repo.changed_paths(state.base, head)
    other_ids = _ids_at(repo, tree, policy, {p for _, p in changed})

    for status, path in changed:
        try:
            kind = (CONFIG_KIND if path in CONFIG_FILES
                    else policy.kind_for_path(path))
        except PolicyError as e:
            state.documents.append(DocState(path, "?", problems=[str(e)]))
            continue
        if kind is None:
            continue
        ds = DocState(path, kind)
        state.documents.append(ds)
        if status == "D":
            ds.problems.append(RETIREMENT)
            continue
        entry = tree[path]
        if entry.mode == "120000":
            ds.problems.append("a controlled document may not be a symbolic "
                               "link")
            continue
        ds.content = repo.cat_blob(entry.oid)
        ds.findings = textcheck.scan_bytes(ds.content)
        try:
            ds.document = (config_document(path, ds.content)
                           if kind == CONFIG_KIND
                           else parse_document(path, ds.content))
        except DocumentError as e:
            ds.problems.append(str(e).removeprefix(f"{path}: "))
            continue
        doc = ds.document
        if not policy.doc_id_allowed(kind, doc.doc_id):
            ds.problems.append(f"{doc.doc_id} is not a valid ID for "
                               f"documents of kind {kind}")
        for other in other_ids.get(doc.doc_id, []):
            ds.problems.append(f"{other} has the same document ID")
        other_ids.setdefault(doc.doc_id, []).append(path)
        ds.problems += [f"this version cannot be signed: {r}"
                        for r in doc.unsignable_reasons()]
        ds.result = verifier.verify_document(doc, kind, tree,
                                             check_table=True)
        ds.problems += ds.result.errors
        for sig in ds.result.signatures:
            if sig.waiting:
                ds.waiting.append(sig)
            elif not sig.valid:
                ds.problems.append(f"signature {sig.tag} does not verify: "
                                   f"{'; '.join(sig.errors) or 'incomplete'}")
    return state


# --- the bot comment --------------------------------------------------------

def summary(state):
    """What the comment reports, compared between checks."""
    docs = []
    for d in state.documents:
        rows = []
        for r in d.rows:
            c = r.filled_by
            rows.append([r.role, c.person_id if c else None,
                         c.gen_time.isoformat() if c else None])
        doc = {"path": d.path, "id": d.label,
               "blob": d.result.blob if d.result else None,
               "rows": rows, "problems": d.problems}
        if d.waiting:
            doc["waiting"] = sorted([s.role, s.person_id] for s in d.waiting)
        docs.append(doc)
    return {"state": state.state, "description": state.description,
            "problems": state.problems, "docs": docs}


def fingerprint(data):
    blob = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()[:16]


def marker(data):
    packed = json.dumps(data, sort_keys=True, separators=(",", ":"))
    b64 = base64.b64encode(packed.encode()).decode()
    return f"<!-- {MARKER} v1 {fingerprint(data)} {b64} -->"


def read_marker(body):
    """(fingerprint, summary) from a bot comment, or None."""
    m = _MARKER_RE.search(body or "")
    if not m:
        return None
    try:
        data = json.loads(base64.b64decode(m.group(2)))
    except ValueError:
        return m.group(1), None
    return m.group(1), data


def what_changed(previous, current, name, limit=10):
    """Sentences saying what changed since the previous comment."""
    if previous is None:
        return ["First check of this pull request."]
    lines = []
    before = {d["path"]: d for d in previous.get("docs", [])}
    now = {d["path"]: d for d in current["docs"]}
    for path, d in now.items():
        old = before.get(path)
        signed_now = {(r[0], r[1]) for r in d["rows"] if r[1]}
        if old is None:
            lines.append(f"{md(d['id'])} is now part of this pull request.")
            continue
        signed_before = {(r[0], r[1]) for r in old["rows"] if r[1]}
        if old.get("blob") != d.get("blob"):
            lost = len(signed_before)
            lines.append(f"{md(d['id'])} changed" + (
                f", so its {lost} earlier signature"
                f"{'s' if lost != 1 else ''} no longer count"
                f"{'s' if lost == 1 else ''}." if lost else "."))
            signed_before = set()
        for role, pid in sorted(signed_now - signed_before):
            lines.append(f"{md(name(pid))} signed {md(d['id'])} as "
                         f"{md(role)}.")
        waited = {tuple(w) for w in old.get("waiting", [])}
        if old.get("blob") != d.get("blob"):
            waited = set()
        for role, pid in sorted({tuple(w) for w in d.get("waiting", [])}
                                - waited):
            lines.append(f"{md(name(pid))} signed {md(d['id'])} as "
                         f"{md(role)}; the signature is waiting for the "
                         "login system's key to be confirmed.")
        for role, pid in sorted(signed_before - signed_now):
            lines.append(f"{md(name(pid))}'s signature on {md(d['id'])} as "
                         f"{md(role)} no longer counts.")
        if d["problems"] and not old.get("problems"):
            lines.append(f"Problems were found in {md(d['id'])}.")
        elif old.get("problems") and not d["problems"]:
            lines.append(f"The problems in {md(d['id'])} are fixed.")
    for path, old in before.items():
        if path not in now:
            lines.append(f"{md(old['id'])} is no longer changed by this "
                         "pull request.")
    if current["problems"] != previous.get("problems"):
        lines.append("The problems with this pull request changed." if
                     current["problems"] else
                     "The problems with this pull request are fixed.")
    if not lines:
        lines.append(f"The status is now: {md(current['description'])}.")
    if len(lines) > limit:
        lines = lines[:limit] + [f"And {len(lines) - limit} more changes."]
    return lines


def row_anchor(doc_state, row_index):
    """The anchor of a row on the signing page, for example
    SOP-002-approver-1 for the first Approver row."""
    row = doc_state.rows[row_index]
    k = sum(1 for r in doc_state.rows[:row_index + 1] if r.role == row.role)
    slug = re.sub(r"[^a-z0-9]+", "-", row.role.lower()).strip("-")
    return f"{doc_state.label}-{slug}-{k}"


def comment_body(state, page_url, previous=None):
    """The bot comment: what changed, then one line per document with a
    column per role (each cell the signer and time, or a Sign link)."""
    current = summary(state)
    lines = [f"**Signatures: {state.signed} of {state.total}**", ""]
    lines += [f"- {s}" for s in what_changed(previous, current,
                                             state.person_name)]
    lines.append("")
    roles = []
    if state.config:
        roles = [r for r in state.config.policy.roles
                 if any(row.role == r for d in state.documents
                        for row in d.rows)]
    if roles:
        lines.append("| Document | " + " | ".join(md(r) for r in roles)
                     + " |")
        lines.append("|---|" + "---|" * len(roles))
    for d in state.documents:
        if not roles:
            break
        label = md(d.label) + (f" {md(d.title)}" if d.title else "")
        cells = []
        for role in roles:
            parts = []
            waiting = [s for s in d.waiting if s.role == role]
            for i, row in enumerate(d.rows):
                if row.role != role:
                    continue
                c = row.filled_by
                w = waiting.pop(0) if not c and waiting else None
                if c:
                    parts.append(f"{md(state.person_name(c.person_id))}, "
                                 f"{c.gen_time:%Y-%m-%d %H:%M} UTC")
                elif d.problems:
                    parts.append("blocked")
                elif w:
                    parts.append(f"{md(state.person_name(w.person_id))}, "
                                 "waiting")
                else:
                    parts.append(f"[Sign]({page_url}#{row_anchor(d, i)})")
            cells.append("<br>".join(parts) or "n/a")
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    if roles:
        lines.append("")
    problems = [md(p) for p in state.problems]
    for d in state.documents:
        problems += [f"{md(d.label)}: {md(p)}" for p in d.problems]
    if problems:
        lines.append("**Problems** (the status is *failure* until they are "
                     "fixed):")
        lines += [f"- {p}" for p in problems]
        lines.append("")
    notes = []
    for d in state.documents:
        doc = d.document
        if (doc is not None and doc.rows and d.signed < d.total
                and any(not r.blank for r in doc.rows)):
            notes.append(f"{md(d.label)}: the Approvals table still shows "
                         "earlier signatures.  They are not part of what is "
                         "signed, and qms-signer replaces them once every "
                         "row is signed.")
    if state.waiting:
        notes.append("A signature marked *waiting* was made with the "
                     "institution login and counts once the login system's "
                     "signing key is confirmed, usually within a few "
                     "minutes.  QA is told if it cannot be.")
    if notes:
        lines.append("**Notes:**")
        lines += [f"- {n}" for n in notes]
        lines.append("")
    left_out = []
    for d in state.documents:
        for item in (d.result.excluded if d.result else []):
            sig = d.signature(item["tag"])
            who = state.person_name(sig.person_id) if sig else item["tag"]
            role = sig.role if sig else "?"
            left_out.append(f"{md(who)} as {md(role)} on {md(d.label)}: "
                            f"{md(item['reason'])}")
    if left_out:
        lines.append("**Signatures left out:**")
        lines += [f"- {x}" for x in left_out]
        lines.append("")
    lines.append(f"The Sign links open [qms-signer's signing page]"
                 f"({page_url}), which shows each document before anything "
                 "is signed.")
    lines.append("")
    lines.append(marker(current))
    return "\n".join(lines) + "\n", fingerprint(current), current


# --- reporting to Forgejo ---------------------------------------------------

def page_url(base_url, full_name, number):
    return f"{base_url}/r/{full_name}/pulls/{number}"


def status_url(base_url, full_name, number):
    return f"{base_url}/status/{full_name}/pulls/{number}"


def previous_comment(forgejo, full_name, number, bot_login):
    """The bot's latest state comment: (fingerprint, summary) or None.  Only
    the bot's own comments count; the bot's token cannot read its account
    number (it has no read:user scope), so it is recognised by login."""
    found = None
    for c in forgejo.comments(full_name, number) or []:
        if (c.get("user") or {}).get("login") != bot_login:
            continue
        parsed = read_marker(c.get("body"))
        if parsed:
            found = parsed
    return found


def report_pull(forgejo, base_url, state, bot_login):
    """Posts the status and, if the state changed, a new comment.  Returns
    what was posted, for logging and tests."""
    posted = []
    target = status_url(base_url, state.full_name, state.number)
    latest = forgejo.latest_status(state.full_name, state.head,
                                   STATUS_CONTEXT)
    if not latest or (latest.get("status") or latest.get("state"),
                      latest.get("description"),
                      latest.get("target_url")) != (
            state.state, state.description, target):
        forgejo.post_status(state.full_name, state.head, state.state,
                            STATUS_CONTEXT, state.description, target)
        posted.append("status")
    previous = previous_comment(forgejo, state.full_name, state.number,
                                bot_login)
    if previous is None and not state.documents and not state.problems:
        return posted
    body, fp, _ = comment_body(
        state, page_url(base_url, state.full_name, state.number),
        previous[1] if previous else None)
    if previous is None or previous[0] != fp:
        forgejo.post_comment(state.full_name, state.number, body)
        posted.append("comment")
    return posted


# --- the checks of the controlled branch ------------------------------------

def check_branch(mirror):
    """Problems with the controlled branch: unsigned or wrongly filled
    documents, untrusted changes to the .qms/ files (Step 8, check 1)."""
    repo = mirror.repo
    trust = build_chain(repo, mirror.branch_ref, mirror.cfg.pins)
    result = verify_ref(repo, mirror.branch_ref, trust, check_tables=True)
    problems = list(result.errors)
    for event in result.trust_events:
        if not event.accepted:
            problems.append(f"change to {event.path} in "
                            f"{event.commit[:12]} is not believed: "
                            f"{event.reason}")
    for d in result.documents:
        label = d.doc_id or d.path
        problems += [f"{label}: {e}" for e in d.errors]
        problems += [f"{label}: {e}" for e in d.table_errors]
        if not d.errors and not d.signed:
            filled = sum(1 for r in d.rows if r.filled_by)
            problems.append(f"{label}: only {filled} of {len(d.rows)} "
                            "required signatures")
        for s in d.signatures:
            if not s.valid:
                problems.append(f"{label}: signature {s.tag} does not "
                                f"verify: {'; '.join(s.errors)}")
    return result.commit, problems


def check_tags(mirror):
    """Signature tags missing from Forgejo, or different there (Step 8,
    check 2).  The worker pushes missing ones again (`Worker._restore`)."""
    report = mirror.sync_tags()
    problems = [f"{n.removeprefix('refs/tags/')} is missing in Forgejo"
                for n in report.missing]
    problems += [f"{n.removeprefix('refs/tags/')} in Forgejo differs from "
                 "the service's copy" for n in report.changed]
    # The confirmer's records: only the confirmer can put one back.
    keys = mirror.sync_login_keys()
    problems += [f"{n.removeprefix('refs/tags/')} is missing in Forgejo "
                 "(only the forge's administrator can restore it)"
                 for n in keys.missing]
    problems += [f"{n.removeprefix('refs/tags/')} in Forgejo differs from "
                 "the service's copy" for n in keys.changed]
    return report, problems
