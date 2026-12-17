"""M7 in the running demo, after the scenarios (pytest runs the files in
name order): the Forgejo settings check against the real Forgejo, the
audit-log anchor, the audit pack with Keycloak's stored OIDC and SAML
replies checked again, and the archive."""

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys

import pytest

import httpx

from qms_signer.core import loginevidence, loginkeys
from qms_signer.core.gitio import Repo
from qms_signer.service import export

from tests.support.demo_env import (FORGEJO, MAILPIT, MODE, REPO,
                                    needs_demo, signer_cli)
from tests.support.scenario import demo_script

pytestmark = needs_demo

REPO_DIR = REPO.replace("/", "__")


def _out(name):
    """Where the command writes: the container's /tmp with compose."""
    return f"/tmp/{name}-{secrets.token_hex(4)}"


def test_forgejo_settings_check_against_the_real_forgejo():
    run = signer_cli("forgejo-audit")
    assert run.returncode == 0, run.stdout + run.stderr
    out = run.stdout
    assert re.search(r"^0 problems, \d+ items to check by hand$", out, re.M)
    for line in ("1. owned by the organization demo-institute; not a mirror",
                 "2. qms-bot has write access",
                 "3. tags audit/*: only qms-bot may create them",
                 "4. main: no pushes, qms/signatures required",
                 "4. only qa may merge",
                 "10. Rebase then fast-forward: off",
                 "10. Delete pull request branch after merge by default: on",
                 "11. Actions are off for this repository",
                 "12. tags loginkey/*: only qms-confirmer may create them",
                 "13. qms-bot sees this repository, to start its workflow, but "
                 "cannot read its files, push to it or administer it"):
        assert line in out, out


def test_keycloaks_keys_were_confirmed_and_qa_was_told(tmp_path):
    """The scenarios signed by OIDC and by SAML: each asked the confirmer,
    whose workflow ran on the real runner and fetched Keycloak's keys."""
    clone = tmp_path / "repo.git"
    admin = (os.environ.get("QMS_ADMIN_USER", "qms-admin"),
             os.environ.get("QMS_ADMIN_PASSWORD", "qms-admin-demo"))
    url = FORGEJO.replace("://", f"://{admin[0]}:{admin[1]}@")
    subprocess.run(["git", "clone", "-q", "--mirror", f"{url}/{REPO}.git",
                    str(clone)], check=True)
    repo = Repo(clone)
    show = lambda path: repo.run("show", f"main:{path}")  # noqa: E731
    found = [loginkeys.read(repo, r.name, show(".qms/allowed_signers"),
                            show(".qms/tsa-roots.pem"))
             for r in repo.for_each_ref(loginkeys.PREFIX)]
    assert sorted(c.record.method for c in found) == ["oidc", "saml"]
    for c in found:
        assert c.valid, c.problems
    # Every OIDC reply verifies, by openssl, with the confirmed key.
    token_key = next(c for c in found if c.record.method == "oidc")
    checked = 0
    for ref in repo.for_each_ref(loginevidence.PREFIX):
        ev = loginevidence.load(repo, ref.name.removeprefix(
            loginevidence.PREFIX))
        if ev.method == "oidc":
            assert loginkeys.verify_id_token(
                loginkeys.parse_id_token(ev.reply), token_key.record.key_pem)
            checked += 1
    assert checked
    mail = httpx.get(f"{MAILPIT}/api/v1/search", params={
        "query": 'subject:"signing key was confirmed"'}).json()
    assert mail["messages_count"] == 2, mail
    assert all(m["To"][0]["Address"] == "carol@demo.localhost"
               for m in mail["messages"])


def test_the_audit_log_is_anchored_and_checks_out():
    run = signer_cli("anchor")  # unless the worker already did today
    assert run.returncode == 0 or "exists already" in run.stderr, run.stderr
    run = signer_cli("audit-verify")
    assert run.returncode == 0, run.stdout + run.stderr
    assert re.search(r"\d+ anchors; the latest, audit/\d{4}-\d\d-\d\d, "
                     r"covers entries up to \d+", run.stdout), run.stdout


def test_the_audit_pack_checks_keycloaks_replies_again(tmp_path):
    out = _out("audit-pack")
    run = signer_cli("audit-report", "--pr", "1", "-o", out, fetch=out,
                     local=tmp_path / "pack")
    assert run.returncode == 0, run.stdout + run.stderr
    text = (tmp_path / "pack/audit-pack.md").read_text()
    assert "| Signatures in scope | 51 |" in text
    assert "its chain is intact" in text
    oidc = re.findall(r"\| oidc \| OK: ID token signed by", text)
    saml = re.findall(r"\| saml \| OK: Response signed by", text)
    assert (len(oidc), len(saml)) == (34, 17)  # Alice and Carol; Bob


def test_the_archive_checks_out_and_its_verifier_runs(tmp_path):
    out = _out("archive")
    packages = ([] if MODE != "native" else ["--packages", os.environ.get(
        "QMS_VERIFIER_PACKAGES", os.path.expanduser(
            "~/.local/opt/qms-verifier-packages"))])
    run = signer_cli("export", out, *packages, fetch=out,
                     local=tmp_path / "out")
    assert run.returncode == 0, run.stdout + run.stderr
    [archive] = (tmp_path / "out").glob("qms-archive-*")
    roots = (archive / f"repos/{REPO_DIR}/tsa-roots.pem").read_bytes()
    assert export.check(archive, roots) == []
    clone = tmp_path / "repo.git"
    subprocess.run(["git", "clone", "-q", "--mirror",
                    str(archive / f"repos/{REPO_DIR}/repo.bundle"),
                    str(clone)], check=True)
    refs = subprocess.run(["git", "--git-dir", str(clone), "for-each-ref",
                           "--format=%(refname)", "refs/pull/"],
                          capture_output=True, text=True).stdout
    assert "refs/pull/1/head" in refs  # each pull request's commits
    # The login evidence travels with the repository: each object holds
    # the reply its name is the SHA-256 of.
    names = subprocess.run(["git", "--git-dir", str(clone), "tag", "-l",
                            "ev/*"], capture_output=True,
                           text=True).stdout.split()
    assert names
    for name in names:
        ev = json.loads(subprocess.run(
            ["git", "--git-dir", str(clone), "cat-file", "blob", name],
            capture_output=True, text=True, check=True).stdout)
        assert hashlib.sha256(ev["reply"].encode()).hexdigest() == (
            name.removeprefix("ev/"))
    # Bob signs with SAML, so the verifier needs pysaml2 and xmlsec1:
    # VERIFY.md's *Before you start*, as written.  The package files suit
    # the Python the service runs, and xmlsec1 must be on this machine.
    from tests.support.fake_saml import xmlsec_binary
    text = (archive / "VERIFY.md").read_text()
    python = re.search(r"(python3\.\d+) -m zipfile", text)[1]
    if not shutil.which(python) or not xmlsec_binary():
        pytest.skip(f"needs {python} and xmlsec1 here")
    section = text.split("## Before you start", 1)[1].split("\n## ", 1)[0]
    [script] = re.findall(r"```sh\n(.*?)```", section, re.S)
    unpacked = tmp_path / "packages"
    done = subprocess.run(
        ["bash", "-c", "set -e\n" + script.replace("/tmp/qms-packages",
                                                   str(unpacked))],
        cwd=archive, capture_output=True, text=True)
    assert done.returncode == 0, done.stdout + done.stderr
    env = {"PATH": "/usr/bin:/bin", "QMS_XMLSEC1": xmlsec_binary(),
           "PYTHONPATH": f"{archive / 'software/verifier'}:{unpacked}"}
    command = [shutil.which(python), "-S", "-m",
               "qms_signer.cli.verify_main", "--repo", str(clone), "--pins",
               str(archive / f"repos/{REPO_DIR}/pins.toml"), "report", "main"]
    run = subprocess.run(command, env=env, capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr
    assert re.search(r"\| Result \| OK \(\d+ of \d+ documents complete\)",
                     run.stdout)
    assert "- pass: login" in run.stdout and "FAIL" not in run.stdout
    # Without the package files, the SAML logins cannot be checked, and the
    # report says so instead of passing them.
    env["PYTHONPATH"] = str(archive / "software/verifier")
    run = subprocess.run(command, env=env, capture_output=True, text=True)
    assert run.returncode == 1
    assert "checking a SAML login needs the pysaml2 library" in run.stdout


def test_the_signature_report_from_a_fresh_clone():
    """The walkthrough's Scenario 4, step 1 (demo/scripts/verify.sh):
    SOP-002 at revision 2, which Dave approved in Bob's place."""
    out = demo_script("verify.sh", "report", "origin/main", "--doc",
                      "SOP-002")
    assert "| Result | OK (1 of 1 documents complete) |" in out
    assert "| Approver | Dave Lee (p-dave) | Approval |" in out
    assert out.count("- pass: login") == 3
