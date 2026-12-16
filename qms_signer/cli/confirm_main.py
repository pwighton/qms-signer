"""qms-confirm: confirm the login-system key that signed one login reply.

    qms-confirm --repo-url URL --pins PINS --key KEY --tsa URL --reply HASH

Run by the forge's administrator's workflow, away from the signing service.
It fetches the QMS repository into --workdir, reads the policy in force
from the genesis pins, fetches the keys the login system publishes, and, if
one of them verifies the reply and has no confirmation yet, pushes a signed,
timestamped confirmation under loginkey/.  The token to fetch and push with
is read from the environment (QMS_CONFIRM_USER, QMS_CONFIRM_TOKEN), never
from the command line.

Exit status: 0 if the key is confirmed (now or already), 1 if the reply
does not verify with any published key, 2 on any other error.
"""

import argparse
import base64
import os
import re
import sys
import tempfile
from pathlib import Path

from .. import confirm
from ..core.errors import QmsError
from ..core.gitio import Repo
from ..core.trust import Pins


def main(argv=None):
    p = argparse.ArgumentParser(prog="qms-confirm", description=__doc__,
                                formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--repo-url", required=True,
                   help="the QMS repository's address in the forge")
    p.add_argument("--branch", default="main")
    p.add_argument("--pins", required=True, help="genesis pins file (TOML)")
    p.add_argument("--key", required=True,
                   help="the confirmer's private SSH key (KEY.pub beside it)")
    p.add_argument("--tsa", action="append", required=True,
                   help="a timestamping authority's address (repeatable)")
    p.add_argument("--reply", required=True,
                   help="the SHA-256 of the reply to examine")
    p.add_argument("--workdir", help="where to keep the copy of the "
                                     "repository (default: a temporary "
                                     "folder)")
    p.add_argument("--tagger",
                   default="qms-confirm <qms-confirm@localhost>")
    p.add_argument("--xmlsec", help="the xmlsec1 program (SAML)")
    p.add_argument("--rewrite", action="append", default=[],
                   metavar="PUBLIC=INTERNAL",
                   help="fetch addresses that start with PUBLIC from "
                        "INTERNAL instead (for a demo whose login system "
                        "cannot be reached from here by its public name)")
    args = p.parse_args(argv)
    if not re.fullmatch(r"[0-9a-f]{64}", args.reply):
        print("qms-confirm: --reply is not a SHA-256", file=sys.stderr)
        return 2
    rewrites = [r.split("=", 1) for r in args.rewrite if "=" in r]

    def fetch(url):
        for public, internal in rewrites:
            if url.startswith(public):
                url = internal + url[len(public):]
                break
        return confirm.http_get(url)
    env = {}
    user, token = (os.environ.get("QMS_CONFIRM_USER"),
                   os.environ.get("QMS_CONFIRM_TOKEN"))
    if user and token:
        basic = base64.b64encode(f"{user}:{token}".encode()).decode()
        env = {"GIT_CONFIG_COUNT": "1",
               "GIT_CONFIG_KEY_0": "http.extraHeader",
               "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}"}
    try:
        with tempfile.TemporaryDirectory(prefix="qms-confirm-") as tmp:
            path = Path(args.workdir or tmp) / "qms.git"
            repo = Repo(path, extra_env=env)
            if not (path / "HEAD").exists():
                path.mkdir(parents=True, exist_ok=True)
                repo.run("init", "--quiet", "--bare")
            branch_ref = f"refs/heads/{args.branch}"
            repo.run("fetch", "--quiet", "--no-write-fetch-head", "--force",
                     args.repo_url, f"+{branch_ref}:{branch_ref}",
                     "+refs/tags/*:refs/tags/*")
            pins = Pins.from_toml(Path(args.pins).read_text())
            outcome = confirm.confirm(
                repo, branch_ref, pins, args.reply, Path(args.key), args.tsa,
                push_url=args.repo_url, tagger=args.tagger, fetch=fetch,
                xmlsec_binary=args.xmlsec)
    except confirm.NotPublished as e:
        print(f"qms-confirm: NOT CONFIRMED: {e}", file=sys.stderr)
        return 1
    except (QmsError, OSError) as e:
        print(f"qms-confirm: {e}", file=sys.stderr)
        return 2
    kid = f", key ID {outcome.key_id}" if outcome.key_id else ""
    print(f"{'confirmed' if outcome.made else 'already confirmed'}: "
          f"{outcome.tag} ({outcome.issuer}{kid})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
