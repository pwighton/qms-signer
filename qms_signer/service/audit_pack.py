"""The audit pack (design plan, *Tools for audits*): what QA hands an
auditor about the signings in scope, made on the service's server because
it needs the audit log and the evidence store.

`qms-signer audit-report` selects signatures by document, pull request,
person or dates, and writes a folder:
- `audit-pack.md`: the selection; the state of the whole audit log (its
  chain, and its anchors in git); each signature in scope with its login
  evidence checked again; and the audit-log extract;
- `audit-log.csv`: the extract, for sorting and filtering;
- `signature-report-<document>.md`: the signature report, with history,
  for each document in scope.

Stored login replies are checked for their signature and their link to the
signing, not for their validity window, which has long passed: an OIDC ID
token against the provider's keys as stored, with the intent's ID as its
nonce; a SAML Response against the provider's metadata as stored,
answering a request that carries the intent's ID.  Other people's failed
logins are left out unless they fall within the selection.
"""

import base64
import csv
import io
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .. import __version__
from ..core import report as sig_report
from ..core import loginevidence, sshsig
from ..core.errors import FormatError, QmsError, ToolError
from ..core.report import md
from ..core.tagformat import parse_message, parse_tag_object, format_time
from ..core.verify import verify_ref
from . import anchor, audit, evidence

SIG_PREFIX = "refs/tags/sig/"
LATER = 10 ** 9  # seconds: a stored reply's validity window is ignored


@dataclass
class Selection:
    doc: str | None = None
    pull: int | None = None
    person: str | None = None
    since: datetime | None = None
    until: datetime | None = None

    def describe(self):
        parts = []
        if self.doc:
            parts.append(f"document {self.doc}")
        if self.pull:
            parts.append(f"pull request #{self.pull}")
        if self.person:
            parts.append(f"person {self.person}")
        if self.since or self.until:
            parts.append("from " + (format_time(self.since) if self.since
                                    else "the start") + " to "
                         + (format_time(self.until) if self.until
                            else "now"))
        return ", ".join(parts)


@dataclass
class Signature:
    tag: str
    record: object
    evidence: tuple = ("", "")  # (OK | PROBLEM | NONE, detail)


@dataclass
class Pack:
    selection: Selection
    repo: str
    signatures: list = field(default_factory=list)
    entries: list = field(default_factory=list)
    chain: list = field(default_factory=list)  # problems
    entry_count: int = 0
    anchors: list = field(default_factory=list)
    anchor_problems: list = field(default_factory=list)
    notes: list = field(default_factory=list)


# --- the signatures in scope ------------------------------------------------

def select_signatures(repo, full_name, sel):
    found = []
    for ref in repo.for_each_ref(SIG_PREFIX):
        try:
            tag = parse_tag_object(repo.run("cat-file", "tag", ref.name))
            rec = parse_message(tag.message.decode("utf-8"))
        except (FormatError, ToolError, UnicodeDecodeError):
            continue  # not a signature; the signature report says so
        if sel.doc and rec.document != sel.doc:
            continue
        if sel.pull and not rec.pull_request.endswith(
                f"/{full_name}/pulls/{sel.pull}"):
            continue
        if sel.person and rec.signer_id != sel.person:
            continue
        if sel.since and rec.signed_at < sel.since:
            continue
        if sel.until and rec.signed_at > sel.until:
            continue
        found.append(Signature(ref.name.removeprefix("refs/tags/"), rec))
    return sorted(found, key=lambda s: (s.record.signed_at, s.tag))


# --- the login evidence -----------------------------------------------------

def _pairs(subject):
    return dict(p.partition("=")[::2] for p in subject.split("; "))


def _check_oidc(stored, rec):
    from joserfc import jwt
    from joserfc.jwk import KeySet
    from .auth.oidc import SAFE_ALGORITHMS
    token = jwt.decode(stored["reply"], KeySet.import_key_set(stored["jwks"]),
                       algorithms=list(SAFE_ALGORITHMS))
    claims = token.claims
    wrong = []
    if claims.get("nonce") != rec.intent_id:
        wrong.append("its nonce is not this signing's intent")
    if f"iss={claims.get('iss')}; sub={claims.get('sub')}" != (
            rec.auth_subject):
        wrong.append("it names another person than Auth-Subject")
    if int(claims.get("auth_time", -1)) != int(rec.auth_time.timestamp()):
        wrong.append("its auth_time differs from Auth-Time")
    return wrong, (f"ID token signed by {claims.get('iss')}, verified "
                   "against the provider's keys as stored")


def _check_saml(stored, rec, saml_cfg):
    from .auth import saml
    sp = stored.get("sp_entity_id") or (saml_cfg and saml_cfg.sp_entity_id)
    acs = stored.get("acs_url")
    if not sp or not acs:
        raise QmsError("the service's SAML entity ID is not known")
    raw = base64.b64encode(stored["reply"].encode()).decode()
    request_id = saml.in_response_to(raw)
    client = saml.make_client(sp, acs, stored["idp_metadata"],
                              stored["issuer"],
                              saml_cfg and saml_cfg.xmlsec_binary,
                              time_diff=LATER)
    resp = client.parse_authn_request_response(
        raw, saml.BINDING_HTTP_POST, outstanding={request_id: "/"})
    wrong = []
    if not (request_id or "").startswith(f"_{rec.intent_id}-"):
        wrong.append("it answers a request for another signing")
    want = _pairs(rec.auth_subject)
    if want.get("issuer") != resp.issuer():
        wrong.append("it comes from another provider than Auth-Subject")
    elif "attribute" in want:
        if resp.ava.get(want["attribute"]) != [want.get("value")]:
            wrong.append("it names another person than Auth-Subject")
    elif resp.name_id is None or resp.name_id.text != want.get("nameid"):
        wrong.append("it names another person than Auth-Subject")
    if int(saml.authn_instant(resp)) != int(rec.auth_time.timestamp()):
        wrong.append("its AuthnInstant differs from Auth-Time")
    return wrong, (f"Response signed by {resp.issuer()}, verified against "
                   "the provider's metadata as stored")


def check_evidence(repo, state_dir, rec, saml_cfg=None):
    """(OK | PROBLEM | NONE, what was found) for one signature's login.

    The reply and the intent are read from the repository's login evidence
    object; the login system's keys, for now, from the evidence store."""
    if rec.auth_method == "forgejo":
        return "NONE", ("Forgejo password: no evidence from a third party "
                        f"({rec.auth_evidence})")
    hexd = rec.auth_evidence.removeprefix("sha256:")
    try:
        ev = loginevidence.load(repo, hexd)
    except FormatError as e:
        return "PROBLEM", f"no login evidence in the repository: {e}"
    wrong = loginevidence.covers(ev, rec)
    if wrong:
        return "PROBLEM", "the login evidence: " + "; ".join(wrong)
    try:
        stored = evidence.load(state_dir, rec.auth_method, hexd)
    except (OSError, ValueError):
        return "PROBLEM", ("the login system's keys for "
                           f"{rec.auth_evidence} are not in the evidence "
                           "store")
    stored["reply"] = ev.reply
    try:
        if rec.auth_method == "oidc":
            wrong, what = _check_oidc(stored, rec)
        else:
            wrong, what = _check_saml(stored, rec, saml_cfg)
    except Exception as e:  # any failure to verify is the finding
        return "PROBLEM", f"the stored reply does not verify: {e}"
    if wrong:
        return "PROBLEM", "; ".join(wrong)
    return "OK", what + "; matches Auth-Evidence, the intent (which lists " \
        "this document, content and role), the person and the login time"


# --- the audit-log extract --------------------------------------------------

def select_entries(conn, sel, signatures, person_forge_id=None):
    intents = {s.record.intent_id for s in signatures}
    tags = {s.tag for s in signatures}
    by_date_only = not (sel.doc or sel.pull or sel.person)
    chosen = []
    for e in audit.entries(conn):
        d = e["data"]
        when = datetime.fromisoformat(e["time"].replace("Z", "+00:00"))
        if (sel.since and when < sel.since) or (sel.until and
                                                when > sel.until):
            continue
        take = by_date_only or d.get("intent") in intents \
            or d.get("tag") in tags
        if sel.person:
            take = take or d.get("person") == sel.person or (
                person_forge_id is not None
                and d.get("forge_user_id") == person_forge_id)
        if sel.doc:
            take = take or d.get("document") == sel.doc
        if sel.pull:
            take = take or d.get("pull") == sel.pull
        if take:
            chosen.append(e)
    return chosen


def entries_csv(entries):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["id", "time_utc", "event", "person", "forge_user_id",
                "pull", "document", "details"])
    for e in entries:
        d = e["data"]
        w.writerow([e["id"], e["time"], e["event"], d.get("person", ""),
                    d.get("forge_user_id", ""), d.get("pull", ""),
                    d.get("document", ""), json.dumps(d, sort_keys=True)])
    return out.getvalue()


# --- writing ----------------------------------------------------------------

def build(svc, conn, full_name, sel, anchors, anchor_notes=()):
    mirror = svc.mirrors[full_name]
    pack = Pack(sel, full_name)
    pack.signatures = select_signatures(mirror.repo, full_name, sel)
    for s in pack.signatures:
        s.evidence = check_evidence(mirror.repo, svc.cfg.state_dir,
                                    s.record, svc.cfg.auth.saml)
    person_forge_id = None
    if sel.person:
        from .reconcile import load_trusted
        trust, config, _ = load_trusted(mirror.repo, mirror.branch_ref,
                                        mirror.cfg.pins)
        person = config and config.registry.people.get(sel.person)
        person_forge_id = person.forge_user_id if person else None
    pack.entries = select_entries(conn, sel, pack.signatures,
                                  person_forge_id)
    pack.chain, pack.entry_count, _ = audit.verify(conn)
    pack.anchors = anchors
    pack.anchor_problems = anchor.check(conn, anchors)
    pack.notes = list(anchor_notes)
    return pack


def _markdown(pack, now, docs):
    sel = pack.selection
    lines = ["# Audit pack", "", "| | |", "|---|---|",
             f"| Made | {now.strftime('%Y-%m-%d %H:%M:%S')} UTC, by "
             f"qms-signer {__version__} |",
             f"| Repository | {md(pack.repo)} |",
             f"| Selection | {md(sel.describe())} |",
             f"| Signatures in scope | {len(pack.signatures)} |",
             f"| Audit-log entries in the extract | {len(pack.entries)} |",
             "", "## The audit log", ""]
    chain = ("intact" if not pack.chain else
             "**broken**: " + "; ".join(md(p) for p in pack.chain))
    lines.append(f"The whole log, {pack.entry_count} entries, was checked, "
                 f"not only the extract: its chain is {chain}.")
    lines.append("")
    if pack.anchors:
        newest = max(pack.anchors, key=lambda a: a.entry)
        lines.append(f"Anchors in git: {len(pack.anchors)}; the latest, "
                     f"{md(newest.tag)}, covers entries up to "
                     f"{newest.entry}.")
    else:
        lines.append("Anchors in git: none yet.")
    for p in pack.anchor_problems:
        lines.append(f"- **{md(p)}**")
    for n in pack.notes:
        lines.append(f"- Note: {md(n)}")
    lines += ["", f"## Signatures in scope ({len(pack.signatures)})", ""]
    if pack.signatures:
        lines += ["| Document | Revision | Role | Signer | Signed at "
                  "(service clock) | Login | Login evidence |",
                  "|---|---|---|---|---|---|---|"]
        for s in pack.signatures:
            r = s.record
            status, detail = s.evidence
            shown = {"OK": "OK", "NONE": "none", "PROBLEM": "**PROBLEM**"}
            lines.append(
                f"| {md(r.document)} | {md(r.revision or '')} | "
                f"{md(r.role)} | {md(r.signer_name)} ({md(r.signer_id)}) | "
                f"{format_time(r.signed_at)} | {md(r.auth_method)} | "
                f"{shown[status]}: {md(detail)} |")
        lines += ["", "Each row's tag, record and timestamp are checked in "
                  "the signature reports:", ""]
        lines += [f"- [{md(d)}](signature-report-{d}.md)" for d in docs]
    lines += ["", f"## Audit-log extract ({len(pack.entries)} entries, also "
              "in audit-log.csv)", ""]
    if pack.entries:
        lines += ["| Time (UTC) | Event | Person | Pull request | Document "
                  "| Details |", "|---|---|---|---|---|---|"]
        for e in pack.entries:
            d = e["data"]
            who = d.get("person") or d.get("username") or d.get(
                "forge_user_id", "")
            rest = {k: v for k, v in d.items()
                    if k not in ("person", "pull", "document")}
            lines.append(f"| {md(e['time'][:19])} | {md(e['event'])} | "
                         f"{md(str(who))} | {md(str(d.get('pull', '')))} | "
                         f"{md(d.get('document', ''))} | "
                         f"{md(json.dumps(rest, sort_keys=True))} |")
    lines += ["", "The extract holds the entries for the signings in scope "
              "(by intent and tag) and those naming the selected person, "
              "document or pull request; with a date range alone, every "
              "entry in the range.  Other people's failed logins are left "
              "out unless they fall within the selection.", ""]
    return "\n".join(lines)


def write(svc, pack, out_dir, now=None):
    """Writes the pack's folder; returns the paths written."""
    now = now or datetime.now(timezone.utc)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    mirror = svc.mirrors[pack.repo]
    docs = sorted({s.record.document for s in pack.signatures})
    written = []
    if docs:
        from .reconcile import load_trusted
        trust, config, _ = load_trusted(mirror.repo, mirror.branch_ref,
                                        mirror.cfg.pins)
        result = verify_ref(mirror.repo, mirror.branch_ref, trust,
                            history=True)
        keys = sshsig.allowed_signer_fingerprints(config.allowed_signers) \
            if config else []
        for d in docs:
            path = out / f"signature-report-{d}.md"
            path.write_text(sig_report.render(
                result, repo_path=pack.repo, service_keys=keys, doc_id=d,
                now=now))
            written.append(path)
    (out / "audit-log.csv").write_text(entries_csv(pack.entries))
    (out / "audit-pack.md").write_text(_markdown(pack, now, docs))
    return [out / "audit-pack.md", out / "audit-log.csv", *written]
