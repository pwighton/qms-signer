"""The signature report (design plan, *Tools for audits*).

Markdown, for reading as it is or converting with any Markdown tool.  Every
check on every signature is listed with its result, pass, fail or not
checked; a failure is never left out.  Text taken from documents and
records is escaped, so it cannot change the report's layout or inject HTML
when the report is converted.
"""

import dataclasses
import re
from datetime import datetime, timezone

from .. import __version__

_ESCAPE = re.compile(r"([\\`*_\[\]<>|#])")
_RESULT = {"pass": "pass", "fail": "**FAIL**", "not checked": "not checked"}


def plain(obj):
    """Results as plain JSON-ready values (the `--json` output)."""
    if dataclasses.is_dataclass(obj):
        return {f.name: plain(getattr(obj, f.name))
                for f in dataclasses.fields(obj)}
    if isinstance(obj, datetime):
        return obj.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(obj, (list, tuple)):
        return [plain(x) for x in obj]
    if isinstance(obj, dict):
        return {k: plain(v) for k, v in obj.items()}
    return obj


def md(text):
    """Text escaped for Markdown, on one line."""
    if text is None:
        return ""
    text = " ".join(str(text).split())
    return _ESCAPE.sub(r"\\\1", text)


def when(t):
    if not t:
        return ""
    return t.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _signature(lines, s, heading="####"):
    lines.append(f"{heading} {md(s.tag)}")
    lines.append("")
    rec = s.record
    state = "valid" if s.valid else "**not valid**"
    lines.append(f"- Result: {state}")
    if rec:
        lines += [
            f"- Signer: {md(s.signer_name)} ({md(rec.signer_id)}), as "
            f"{md(rec.role)}",
            f"- Meaning: {md(rec.meaning)}; statement: "
            f"\"{md(rec.statement)}\"",
            f"- TSA time: {when(s.gen_time) or 'none'}; service clock: "
            f"{when(rec.signed_at)}",
            f"- Login: {md(rec.auth_method)}, {md(rec.auth_subject)}, at "
            f"{when(rec.auth_time)}; evidence {md(rec.auth_evidence)}",
            f"- Intent: {md(rec.intent_id)}, item {rec.batch_index} of "
            f"{rec.batch_size}",
            f"- Registry {md(rec.registry_blob)}; policy "
            f"{md(rec.policy_blob)}",
            f"- Service: qms-signer {md(rec.service_version)}, key "
            f"{md(rec.service_key)}",
        ]
    lines.append(f"- Timestamp tag: {md(s.ts_tag)}")
    lines.append("- Checks:")
    for c in s.checks:
        lines.append(f"    - {_RESULT[c['result']]}: {md(c['check'])}")
        for d in c["details"]:
            lines.append(f"        - {md(d)}")
    lines.append("")


def _document(lines, d):
    title = f"{md(d.doc_id or d.path)}: {md(d.title)}" if d.title else md(
        d.doc_id or d.path)
    lines += [f"## {title}", ""]
    state = "complete" if d.complete else "**INCOMPLETE**"
    lines += [
        f"- Status: {state}",
        f"- Path: {md(d.path)}; kind: {md(d.kind)}",
        f"- Revision: {md(d.revision) or 'none'}",
        f"- Canonical form: {md(d.canonical_form)}, blob {md(d.blob)}, "
        f"SHA-256 {md(d.sha256)}",
    ]
    if d.table_checked:
        table = ("matches the signatures" if not d.table_errors
                 else "**does not match the signatures**")
        lines.append(f"- Approvals table: {table}")
    for e in d.errors + d.table_errors:
        lines.append(f"- **Error:** {md(e)}")
    lines.append("")
    if d.rows:
        lines += ["### Required rows", "",
                  "| Role | Signed by | Meaning | TSA time | Tag |",
                  "|---|---|---|---|---|"]
        by_tag = {s.tag: s for s in d.signatures}
        for row in d.rows:
            c = row.filled_by
            if c is None:
                lines.append(f"| {md(row.role)} | **unsigned** |  |  |  |")
                continue
            s = by_tag[c.tag]
            lines.append(f"| {md(row.role)} | {md(s.signer_name)} "
                         f"({md(c.person_id)}) | {md(s.meaning)} | "
                         f"{when(c.gen_time)} | {md(c.tag)} |")
        lines.append("")
    if d.excluded:
        lines += ["### Valid signatures not counted", ""]
        lines += [f"- {md(x['tag'])}: {md(x['reason'])}" for x in d.excluded]
        lines.append("")
    if d.signatures:
        lines += ["### Signatures", ""]
        for s in d.signatures:
            _signature(lines, s)
    if d.history:
        lines += ["### Earlier versions", "",
                  "These signatures are on earlier content and do not count "
                  "for the current version.", ""]
        for v in d.history:
            lines += [f"#### Blob {md(v['blob'])} (revision "
                      f"{md(v['revision']) or 'unknown'})", ""]
            for s in v["signatures"]:
                _signature(lines, s, heading="#####")


def render(result, *, repo_path, service_keys, doc_id=None, now=None):
    """The report for a verify.RefResult, as Markdown text."""
    now = now or datetime.now(timezone.utc)
    docs = [d for d in result.documents
            if doc_id is None or d.doc_id == doc_id]
    complete = sum(1 for d in docs if d.complete)
    if result.trust_mode == "genesis":
        trust = f"genesis pins, genesis commit {md(result.genesis_commit)}"
    else:
        trust = f"**{md(result.trust_mode)}**: {md(result.trust_warning)}"
    if doc_id is None:
        ok = result.ok
    else:
        ok = bool(docs) and complete == len(docs) and not result.errors
    lines = [
        "# Signature report", "",
        "| | |", "|---|---|",
        f"| Repository | {md(repo_path)} |",
        f"| Ref | {md(result.ref)} |",
        f"| Commit | {md(result.commit)} |",
        f"| Trust | {trust} |",
        f"| Result | {'OK' if ok else '**FAIL**'} ({complete} of "
        f"{len(docs)} documents complete) |", "",
    ]
    for e in result.errors:
        lines.append(f"- **Error:** {md(e)}")
    if result.errors:
        lines.append("")
    if doc_id is not None and not docs:
        lines += [f"No controlled document has ID {md(doc_id)}.", ""]
    for d in docs:
        _document(lines, d)
    if result.trust_events:
        lines += ["## Changes to the .qms/ files", "",
                  "| Commit | File | Version | Believed | Why |",
                  "|---|---|---|---|---|"]
        for e in result.trust_events:
            lines.append(f"| {md(e.commit[:12])} | {md(e.path)} | "
                         f"{md((e.blob or 'deleted')[:12])} | "
                         f"{'yes' if e.accepted else '**no**'} | "
                         f"{md(e.reason)} |")
        lines.append("")
    lines += ["---", "",
              f"Made by qms-verify {__version__} on {when(now)} from commit "
              f"{md(result.commit)}.  Service keys in force: "
              + ("; ".join(f"{md(fp)} ({md(principal)})"
                           for principal, fp, _ in service_keys) or "none")
              + ".", ""]
    return "\n".join(lines)
