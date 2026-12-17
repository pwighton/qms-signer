"""What a Forgejo site administrator could do behind the QMS's back, for
the walkthrough's Scenario 3 (DEMO.md), and how QA undoes it.

    python -m demo.tamper force-merge   merge an unsigned change into main
    python -m demo.tamper revert        open the pull request that undoes it
    python -m demo.tamper delete-tag    delete a signature tag

Each acts through Forgejo's API as the site administrator, `qms-admin`,
and says what it did and what qms-signer should do about it.  Settings come
from the same QMS_* environment variables as the setup step (demo/seed);
`demo/scripts/tamper-*.sh` run this where those are set.
"""

import argparse
import base64
import os
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

from .seed.forgejo import Forgejo
from .seed.people import BOT, ORG, REPO

BASE = f"/repos/{ORG}/{REPO}"
DOCUMENT = ("SOP-004--Computer_System_Validation_Data_Integrity_and_Data_"
            "Management_Procedure.md")
UNSIGNED = "\nThis sentence was merged without any signature.\n"


def say(message):
    print(f"tamper: {message}", flush=True)


def connect():
    env = os.environ.get
    return Forgejo(env("QMS_FORGEJO_INTERNAL", "http://forgejo:3000"),
                   env("QMS_ADMIN_USER", "qms-admin"),
                   os.environ["QMS_ADMIN_PASSWORD"])


def file_at(api, path, ref):
    """(text, blob id) of a file at a branch or commit."""
    got = api.call("GET", f"{BASE}/contents/{quote(path)}?ref={ref}")
    return base64.b64decode(got["content"]).decode(), got["sha"]


def main_commit(api):
    sha = api.call("GET", f"{BASE}/branches/main")["commit"]["id"]
    return api.call("GET", f"{BASE}/git/commits/{sha}")


def force_merge(api, args):
    """Mallory opens a pull request that changes SOP-004 and nobody signs
    it.  The site administrator joins the team that may merge, merges past
    the pending status, and leaves the team again."""
    text, blob = file_at(api, DOCUMENT, "main")
    if UNSIGNED in text:
        sys.exit("tamper: main already holds the unsigned change; run "
                 "`revert` and merge its pull request first")
    branch = f"unsigned-{int(time.time())}"
    api.call("PUT", f"{BASE}/contents/{quote(DOCUMENT)}", {
        "branch": "main", "new_branch": branch, "sha": blob,
        "message": "SOP-004: a change nobody signs",
        "content": base64.b64encode((text.rstrip("\n") + "\n" + UNSIGNED)
                                    .encode()).decode()}, sudo="mallory")
    number = api.call("POST", f"{BASE}/pulls", {
        "title": "SOP-004: a change nobody signs", "head": branch,
        "base": "main"}, sudo="mallory")["number"]
    say(f"mallory opened pull request #{number}, which changes SOP-004; "
        "nobody has signed it")
    teams = {t["name"]: t["id"] for t in api.call("GET", f"/orgs/{ORG}/teams")}
    api.call("PUT", f"/teams/{teams['qa']}/members/{api.user}")
    say(f"{api.user} joined the team qa, the only one that may merge")
    try:
        for _ in range(60):
            pull = api.call("GET", f"{BASE}/pulls/{number}")
            if pull.get("mergeable"):
                break
            time.sleep(1)
        for _ in range(60):
            done = api.call("POST", f"{BASE}/pulls/{number}/merge", {
                "Do": "merge", "force_merge": True}, allow=(405,))
            if done is not None:
                break
            time.sleep(1)  # Forgejo is still checking the pull request
        else:
            sys.exit("tamper: Forgejo refused the forced merge")
    finally:
        api.call("DELETE", f"/teams/{teams['qa']}/members/{api.user}")
    say(f"{api.user} merged #{number} past the pending status "
        "(force_merge), and left the team again")
    say("expect, within a minute: an email to QA, \"qms-signer: problems "
        f"found in {ORG}/{REPO}\", naming SOP-004")
    say("to undo it: `revert`, then Carol merges the pull request it opens")


def revert(api, args):
    """Carol opens a pull request that puts SOP-004 back as it was signed.
    Its content is the signed content again, so its signatures count again
    and nobody needs to sign."""
    commit = main_commit(api)
    now, blob = file_at(api, DOCUMENT, "main")
    if UNSIGNED not in now:
        sys.exit("tamper: main does not hold the unsigned change")
    before = now.replace(UNSIGNED, "", 1)
    branch = f"revert-{commit['sha'][:10]}"
    api.call("PUT", f"{BASE}/contents/{quote(DOCUMENT)}", {
        "branch": "main", "new_branch": branch, "sha": blob,
        "message": "SOP-004: back to the signed revision",
        "content": base64.b64encode(before.encode()).decode()},
        sudo="carol")
    number = api.call("POST", f"{BASE}/pulls", {
        "title": "SOP-004: back to the signed revision", "head": branch,
        "base": "main",
        "body": f"Undoes {commit['sha'][:10]}, which was merged without "
                "signatures."}, sudo="carol")["number"]
    say(f"carol opened pull request #{number}, which puts SOP-004 back as "
        "it was signed")
    say("expect: its status turns to success without anyone signing, "
        "because the signatures on that content are still there; Carol "
        "merges it, and QA gets \"qms-signer: problems fixed in "
        f"{ORG}/{REPO}\"")


def delete_tag(api, args):
    """The site administrator lifts the protection of the signature tags,
    deletes one, and protects them again."""
    tag = args.tag
    if tag is None:
        refs = api.call("GET", f"{BASE}/git/refs/tags/sig/")
        names = sorted(r["ref"].removeprefix("refs/tags/") for r in refs)
        if not names:
            sys.exit("tamper: there is no signature tag yet; sign something "
                     "first")
        tag = names[0]
    rules = [r for r in api.call("GET", f"{BASE}/tag_protections")
             if r["name_pattern"] == "sig/*"]
    for rule in rules:
        api.call("DELETE", f"{BASE}/tag_protections/{rule['id']}")
    say("lifted the protection of sig/*")
    try:
        # By git: Forgejo's API for deleting a tag answered 404 for these
        # tags when tried (Forgejo 17.0.2).
        with tempfile.TemporaryDirectory() as scratch:
            subprocess.run(["git", "init", "-q", scratch], check=True)
            subprocess.run(
                ["git", "-C", scratch, "-c", "credential.helper=", "-c",
                 f"http.extraHeader=Authorization: {api._auth}", "push",
                 "-q", f"{api.base}/{ORG}/{REPO}.git", f":refs/tags/{tag}"],
                check=True)
    finally:
        api.call("POST", f"{BASE}/tag_protections", {
            "name_pattern": "sig/*", "whitelist_usernames": [BOT]})
    say(f"deleted the tag {tag}, and protected sig/* again")
    say("expect, within a minute: qms-signer pushes the tag back from its "
        "own copy, and emails QA and IT security \"qms-signer: problems "
        f"found in {ORG}/{REPO}\", then \"problems fixed\"")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m demo.tamper",
                                     description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("force-merge", help="merge an unsigned change into main")
    sub.add_parser("revert", help="open the pull request that undoes it")
    d = sub.add_parser("delete-tag", help="delete a signature tag")
    d.add_argument("tag", nargs="?", help="the tag (default: the first "
                   "signature tag by name)")
    args = parser.parse_args(argv)
    {"force-merge": force_merge, "revert": revert,
     "delete-tag": delete_tag}[args.command](connect(), args)


if __name__ == "__main__":
    main()
