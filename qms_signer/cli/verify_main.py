"""qms-verify: check the signatures in a QMS repository.

    qms-verify ref [REV]           every controlled document at REV
    qms-verify tag TAG             one signature tag
    qms-verify report [REV]        the signature report (Markdown or JSON)
    qms-verify fill PATH           write the Approvals table from signatures
    qms-verify clear PATH          blank the Name and Signature/Date cells
    qms-verify trust [REV]         the chain of changes to the .qms/ files
    qms-verify trust --init [REV]  genesis pins for the .qms/ files at REV

Trust starts from genesis pins: --pins FILE, or the file named by
QMS_VERIFY_PINS.  --trust-history trusts the ref's own history instead,
for development only.

Exit status: 0 when everything checks out, 1 when something does not, 2 for
usage or configuration errors.
"""

import argparse
import dataclasses
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from .. import __version__
from ..core import report, sshsig, tablefill
from ..core.errors import QmsError
from ..core.gitio import Repo
from ..core.trust import Pins, build_chain, from_history, pins_at
from ..core.verify import (document_for_fill, load_config, verify_ref,
                           verify_tag)


class UsageError(QmsError):
    pass


def _plain(obj):
    if dataclasses.is_dataclass(obj):
        return {f.name: _plain(getattr(obj, f.name))
                for f in dataclasses.fields(obj)}
    if isinstance(obj, datetime):
        return obj.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(obj, (list, tuple)):
        return [_plain(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _plain(v) for k, v in obj.items()}
    return obj


def _when(t):
    return t.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _print_signature(s, indent=""):
    state = "valid" if s.valid else "INVALID"
    who = s.signer_name or s.person_id or "?"
    when = f", TSA {_when(s.gen_time)}" if s.gen_time else ""
    print(f"{indent}{state}  {s.tag}  ({who} as {s.role}{when})")
    for e in s.errors:
        print(f"{indent}    - {e}")


def _print_document(d, config=False):
    label = d.doc_id or d.path
    if config:
        state = "signed" if d.signed else "unsigned"
    else:
        state = "complete" if d.complete else "INCOMPLETE"
    print(f"{label}  {state}  ({d.path})")
    for e in d.errors + d.table_errors:
        print(f"    error: {e}")
    names = {s.tag: s.signer_name for s in d.signatures}
    for row in d.rows:
        c = row.filled_by
        if c:
            print(f"    {row.role}: {names.get(c.tag) or c.person_id} "
                  f"({c.person_id}), {_when(c.gen_time)}")
        else:
            print(f"    {row.role}: unsigned")
    for s in d.signatures:
        if not s.valid:
            _print_signature(s, "    ")
    for x in d.excluded:
        print(f"    not counted: {x['tag']}: {x['reason']}")


def _print_ref(r):
    print(f"qms-verify {__version__}: {r.ref} ({r.commit or '?'})")
    if r.trust_mode == "genesis":
        print(f"trust: genesis pins (genesis commit {r.genesis_commit})")
    else:
        print(f"trust: {r.trust_mode}")
        print(f"WARNING: {r.trust_warning}")
    for e in r.errors:
        print(f"error: {e}")
    for d in r.documents:
        _print_document(d)
    if r.config_documents:
        print("configuration files at this commit (whether a version is "
              "believed is decided by the trust chain):")
        for d in r.config_documents:
            _print_document(d, config=True)
    bad = sum(1 for d in r.documents if not d.complete)
    total = len(r.documents)
    print(f"result: {'OK' if r.ok else 'FAIL'} "
          f"({total - bad} of {total} documents complete)")


def _trust(args, repo, rev):
    if args.trust_history:
        return from_history(repo, rev)
    path = args.pins or os.environ.get("QMS_VERIFY_PINS")
    if not path:
        raise UsageError("no genesis pins: give --pins FILE or set "
                         "QMS_VERIFY_PINS (--trust-history is for "
                         "development only)")
    return build_chain(repo, rev, Pins.from_toml(Path(path).read_text()))


def _service_keys(repo, trust):
    config, _ = load_config(repo, trust.current)
    if config is None:
        return []
    return sshsig.allowed_signer_fingerprints(config.allowed_signers)


def _cmd_ref(args, repo):
    result = verify_ref(repo, args.rev, _trust(args, repo, args.rev),
                        check_tables=not args.signatures_only)
    if args.json:
        print(json.dumps(_plain(result), indent=2))
    else:
        _print_ref(result)
    return result.ok


def _cmd_tag(args, repo):
    trust = _trust(args, repo, args.rev)
    result = verify_tag(repo, args.tag, trust)
    if args.json:
        out = _plain(result)
        out["trust_mode"] = trust.mode
        out["trust_warning"] = trust.warning
        print(json.dumps(out, indent=2))
    else:
        if trust.warning:
            print(f"WARNING: {trust.warning}")
        _print_signature(result)
    return result.valid


def _cmd_report(args, repo):
    trust = _trust(args, repo, args.rev)
    result = verify_ref(repo, args.rev, trust, history=args.history)
    keys = _service_keys(repo, trust)
    now = datetime.now(timezone.utc)
    if args.json:
        out = _plain(result)
        out["generated_at"] = _plain(now)
        out["verifier"] = f"qms-verify {__version__}"
        out["service_keys"] = [{"principal": p, "fingerprint": f,
                                "options": o} for p, f, o in keys]
        if args.doc:
            out["documents"] = [d for d in out["documents"]
                                if d["doc_id"] == args.doc]
        text = json.dumps(out, indent=2) + "\n"
    else:
        text = report.render(result, repo_path=str(Path(args.repo).resolve()),
                             service_keys=keys, doc_id=args.doc, now=now)
    if args.output:
        Path(args.output).write_text(text)
    else:
        sys.stdout.write(text)
    docs = [d for d in result.documents
            if args.doc is None or d.doc_id == args.doc]
    return not result.errors and bool(docs) and all(d.complete for d in docs)


def _cmd_fill(args, repo):
    path = Path(args.repo, args.path)
    trust = _trust(args, repo, args.rev)
    doc, result = document_for_fill(repo, args.path, path.read_bytes(),
                                    trust, args.rev)
    path.write_bytes(tablefill.fill(doc, result.expected))
    filled = sum(1 for e in result.expected if e.name)
    print(f"{args.path}: {filled} of {len(result.expected)} Approvals rows "
          "filled from valid signatures")
    for e in result.errors:
        print(f"error: {e}")
    return result.signed and not result.errors


def _cmd_clear(args, repo):
    from ..core.docparse import parse_document
    path = Path(args.repo, args.path)
    doc = parse_document(args.path, path.read_bytes())
    path.write_bytes(tablefill.clear(doc))
    print(f"{args.path}: Name and Signature/Date cells cleared")
    return True


def _cmd_trust(args, repo):
    if args.init:
        sys.stdout.write(pins_at(repo, args.rev).to_toml())
        return True
    trust = _trust(args, repo, args.rev)
    if args.json:
        print(json.dumps(_plain(trust), indent=2, default=list))
        return not trust.errors
    print(f"trust: {trust.mode}"
          + (f" (genesis commit {trust.genesis_commit})"
             if trust.genesis_commit else ""))
    if trust.warning:
        print(f"WARNING: {trust.warning}")
    for e in trust.errors:
        print(f"error: {e}")
    for e in trust.events:
        state = "believed" if e.accepted else "NOT BELIEVED"
        print(f"{e.commit[:12]}  {e.path}  {(e.blob or 'deleted')[:12]}  "
              f"{state}: {e.reason}")
    print("in force:")
    for p, b in trust.current.items():
        print(f"    {p}  {b}")
    return not trust.errors and all(e.accepted for e in trust.events)


def main(argv=None):
    p = argparse.ArgumentParser(prog="qms-verify", description=__doc__,
                                formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--repo", default=".", help="repository path")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--pins", help="genesis pins file (TOML)")
    p.add_argument("--trust-history", action="store_true",
                   help="trust the ref's own history (development only)")
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("ref", help="every controlled document at a ref")
    r.add_argument("rev", nargs="?", default="HEAD")
    r.add_argument("--signatures-only", action="store_true",
                   help="skip the Approvals table check, as on a pull "
                        "request still collecting signatures")
    t = sub.add_parser("tag", help="one signature tag")
    t.add_argument("tag")
    t.add_argument("--rev", default="HEAD",
                   help="where the trust chain ends (default HEAD)")
    rp = sub.add_parser("report", help="the signature report")
    rp.add_argument("rev", nargs="?", default="HEAD")
    rp.add_argument("--doc", help="one document, by ID")
    rp.add_argument("--history", action="store_true",
                    help="include signatures on earlier versions")
    rp.add_argument("-o", "--output", help="write to a file")
    f = sub.add_parser("fill", help="fill the Approvals table of a file in "
                                    "the working tree from its signatures")
    f.add_argument("path")
    f.add_argument("--rev", default="HEAD")
    c = sub.add_parser("clear", help="blank the Approvals table's Name and "
                                     "Signature/Date cells")
    c.add_argument("path")
    tr = sub.add_parser("trust", help="the chain of changes to .qms/")
    tr.add_argument("rev", nargs="?", default="HEAD")
    tr.add_argument("--init", action="store_true",
                    help="print genesis pins for the .qms/ files at REV")
    args = p.parse_args(argv)

    commands = {"ref": _cmd_ref, "tag": _cmd_tag, "report": _cmd_report,
                "fill": _cmd_fill, "clear": _cmd_clear, "trust": _cmd_trust}
    try:
        ok = commands[args.command](args, Repo(args.repo))
    except (QmsError, OSError) as e:
        print(f"qms-verify: {e}", file=sys.stderr)
        return 2
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
