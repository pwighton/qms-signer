"""M7 in the running demo, after the scenarios (pytest runs the files in
name order): the Forgejo settings check against the real Forgejo, the
audit-log anchor, the audit pack with Keycloak's stored OIDC and SAML
replies checked again, and the archive."""

import hashlib
import json
import re
import secrets
import subprocess
import sys

from qms_signer.service import export

from tests.support.demo_env import REPO, needs_demo, signer_cli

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
                 "10. Delete pull request branch after merge by default: on"):
        assert line in out, out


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
    run = signer_cli("export", out, fetch=out, local=tmp_path / "out")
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
    run = subprocess.run(
        [sys.executable, "-S", "-m", "qms_signer.cli.verify_main",
         "--repo", str(clone),
         "--pins", str(archive / f"repos/{REPO_DIR}/pins.toml"),
         "report", "main"],
        env={"PATH": "/usr/bin:/bin",
             "PYTHONPATH": str(archive / "software/verifier")},
        capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr
    assert re.search(r"\| Result \| OK \(\d+ of \d+ documents complete\)",
                     run.stdout)
