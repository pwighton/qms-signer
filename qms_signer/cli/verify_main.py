"""qms-verify: check the signatures in a QMS repository.

    qms-verify ref [REF]        every controlled document at REF
    qms-verify tag TAG          one signature tag

Exit status: 0 when everything checks out, 1 when something does not, 2 for
usage errors.
"""

import argparse
import dataclasses
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .. import __version__
from ..core.errors import QmsError
from ..core.gitio import Repo
from ..core.verify import TrustSet, verify_ref, verify_tag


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
        state = "signed" if d.complete else "unsigned"
    else:
        state = "complete" if d.complete else "INCOMPLETE"
    print(f"{label}  {state}  ({d.path})")
    for e in d.errors:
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
    print(f"trust: {r.trust_mode}")
    if r.trust_warning:
        print(f"WARNING: {r.trust_warning}")
    for e in r.errors:
        print(f"error: {e}")
    for d in r.documents:
        _print_document(d)
    if r.config_documents:
        print("configuration files (for information: which versions need "
              "signatures is decided by the trust chain, milestone M2):")
        for d in r.config_documents:
            _print_document(d, config=True)
    bad = sum(1 for d in r.documents if not d.complete)
    total = len(r.documents)
    print(f"result: {'OK' if r.ok else 'FAIL'} "
          f"({total - bad} of {total} documents complete)")


def _trust(args):
    if args.trust_file:
        return TrustSet.from_json(Path(args.trust_file).read_text())
    return None  # the ref's own history (development mode)


def main(argv=None):
    p = argparse.ArgumentParser(prog="qms-verify", description=__doc__,
                                formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--repo", default=".", help="repository path")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--trust-file",
                   help="JSON list of trusted .qms/ file versions; without "
                        "it, the ref's own history is trusted (development "
                        "mode until M2)")
    sub = p.add_subparsers(dest="command", required=True)
    r = sub.add_parser("ref", help="every controlled document at a ref")
    r.add_argument("rev", nargs="?", default="HEAD")
    t = sub.add_parser("tag", help="one signature tag")
    t.add_argument("tag")
    t.add_argument("--rev", default="HEAD",
                   help="where to read the .qms/ files (default HEAD)")
    args = p.parse_args(argv)

    try:
        repo = Repo(args.repo)
        trust = _trust(args)
        if args.command == "ref":
            result = verify_ref(repo, args.rev, trust)
            ok = result.ok
            if args.json:
                print(json.dumps(_plain(result), indent=2))
            else:
                _print_ref(result)
        else:
            result, trust = verify_tag(repo, args.tag, args.rev, trust)
            ok = result.valid
            if args.json:
                out = _plain(result)
                out["trust_mode"] = trust.mode
                out["trust_warning"] = trust.warning
                print(json.dumps(out, indent=2))
            else:
                if trust.warning:
                    print(f"WARNING: {trust.warning}")
                _print_signature(result)
    except (QmsError, OSError) as e:
        print(f"qms-verify: {e}", file=sys.stderr)
        return 2
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
