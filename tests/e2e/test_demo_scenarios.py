"""The walkthrough's Scenarios 1 and 2, end to end in the running demo,
with the institution login (Keycloak).

Scenario 1: Alice, Bob and Carol sign the first release (51 rows), Alice
and Carol by OIDC and Bob by SAML; the bot fills the tables, Carol merges,
and main checks out.  Scenario 2: Alice revises SOP-002, Dave approves in
Bob's place, and the table then names Dave.  Between them, the tests merge
in each of the three merge styles the demo allows.

These tests change the demo: run them on a fresh one, after the D1 and M3
checks (pytest runs the files in name order):

    QMS_DEMO=compose QMS_DEMO_PINS=/tmp/pins.toml \\
        .venv/bin/python -m pytest -q tests/e2e -m demo
"""

import base64
import os
import re
import subprocess
import time

import httpx
import pytest

from qms_signer.cli.verify_main import main as qms_verify

from tests.support.browser import (browser, forgejo_authorize_if_asked,
                                   forgejo_login_via_keycloak,
                                   keycloak_login, post_saml_response)
from tests.support.demo_env import (FORGEJO, KEYCLOAK_ISSUER, MAILPIT, REPO,
                                    SIGNER, needs_demo, pins_path)
from tests.support.forgejo_local import Admin

pytestmark = needs_demo

SOP_002 = "SOP-002--Document_and_Records_Controls_Procedure.md"
SOP_003 = "SOP-003--Risk_Management_and_Quality_Risk_Management_Procedure.md"
KEYCLOAK_IDS = {"alice": "0a11ce00-0000-4000-8000-000000000001",
                "bob": "0b0b0000-0000-4000-8000-000000000002"}


@pytest.fixture(scope="module")
def admin():
    # Bob signs by SAML, and these tests run qms-verify here, which checks a
    # SAML login with xmlsec1.  Said before anything is signed, so the demo
    # stays fresh.
    from tests.support.fake_saml import xmlsec_binary
    if not xmlsec_binary():
        pytest.fail("these tests verify SAML logins on this machine: "
                    "install xmlsec1 (or set QMS_XMLSEC1) and run again")
    return Admin(FORGEJO, (os.environ.get("QMS_ADMIN_USER", "qms-admin"),
                           os.environ.get("QMS_ADMIN_PASSWORD",
                                          "qms-admin-demo")))


def wait_for(what, check, timeout=120):
    end = time.time() + timeout
    while True:
        value = check()
        if value:
            return value
        if time.time() > end:
            pytest.fail(f"timed out waiting for {what}")
        time.sleep(2)


def bot_comment(admin, number):
    comments = admin.api("GET", f"/repos/{REPO}/issues/{number}/comments")
    bodies = [c["body"] for c in comments if c["user"]["login"] == "qms-bot"]
    return bodies[-1] if bodies else ""


def status(admin, number):
    head = admin.api("GET", f"/repos/{REPO}/pulls/{number}")["head"]["sha"]
    combined = admin.api("GET", f"/repos/{REPO}/commits/{head}/status")
    for s in combined.get("statuses") or []:
        if s["context"] == "qms/signatures":
            return s["status"], s["description"]
    return None


def sign(name, number, role, method="oidc"):
    """A person ticks every row of `role` they can sign and signs, logging
    in to Keycloak again by `method`.  Returns the receipt page."""
    client = browser()
    forgejo_login_via_keycloak(client, FORGEJO, name, f"{name}-demo")
    page_url = f"{SIGNER}/r/{REPO}/pulls/{number}"
    page = forgejo_authorize_if_asked(client, client.get(page_url))
    assert str(page.url) == page_url, page.url
    rows = [v for v in re.findall(r'name="row" value="([^"]+)"', page.text)
            if v.endswith(f"|{role}")]
    assert rows, f"{name} has no {role} rows to sign"
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.text)[1]
    head = re.search(r'name="head" value="([0-9a-f]{40})"', page.text)[1]
    r = client.post(f"{page_url}/intent", data={
        "csrf_token": csrf, "head": head, "row": rows})
    assert "You are about to sign" in r.text, r.text[:500]
    link = re.search(rf'href="(/intent/[0-9a-f]{{64}}/{method})"', r.text)[1]
    r = client.get(f"{SIGNER}{link}")
    # The forced login: Keycloak asks again although the session is open.
    assert "kc-form-login" in r.text, f"no forced login: {r.url}"
    r = keycloak_login(client, r, name, f"{name}-demo")
    if method == "saml":
        r = post_saml_response(client, r)
    assert str(r.url).endswith("/receipt"), r.text[:800]
    return r, len(rows)


def merge_as(admin, user, number, style="merge"):
    for _ in range(60):
        r = httpx.post(f"{FORGEJO}/api/v1/repos/{REPO}/pulls/{number}/merge",
                       json={"Do": style}, auth=admin.auth,
                       headers={"Sudo": user}, timeout=30)
        if r.status_code != 405 or "try again later" not in r.text:
            return r
        time.sleep(1)
    return r


def revise(admin, path, branch, note, change):
    """Alice makes revision 2 of a released document, in Forgejo's editor,
    on a new branch, and opens a pull request; returns its number."""
    url = f"/repos/{REPO}/contents/{path}"
    current = admin.api("GET", f"{url}?ref=main")
    text = base64.b64decode(current["content"]).decode()
    text = text.replace("- Revision: 1", "- Revision: 2", 1)
    text = re.sub(r"- Effective date: \S+", "- Effective date: 2026-12-01",
                  text, count=1)
    text = text.replace(
        "|  |  |  | Initial release |  |",
        "|  |  |  | Initial release |  |\n"
        f"| 2 | 2026-12-01 | Alice Smith | {note} | No |", 1)
    admin.api("PUT", url, {
        "branch": "main", "new_branch": branch, "sha": current["sha"],
        "message": f"{path[:7]} revision 2",
        "content": base64.b64encode(change(text).encode()).decode()},
        sudo="alice")
    pr = admin.api("POST", f"/repos/{REPO}/pulls", {
        "title": f"{path[:7]} revision 2", "head": branch, "base": "main"},
        sudo="alice")
    return pr["number"]


def main_commit(admin):
    sha = admin.api("GET", f"/repos/{REPO}/branches/main")["commit"]["id"]
    return admin.api("GET", f"/repos/{REPO}/git/commits/{sha}")


def verify_main(tmp_path, capsys):
    clone = tmp_path / "obs-qms"
    subprocess.run(["git", "clone", "-q", f"{FORGEJO}/{REPO}.git",
                    str(clone)], check=True)
    code = qms_verify(["--repo", str(clone), "--pins", str(pins_path()),
                       "ref", "origin/main"])
    return code, capsys.readouterr().out, clone


def test_scenario_1_first_release(admin, tmp_path, capsys):
    pr = admin.api("GET", f"/repos/{REPO}/pulls/1")
    if pr["state"] != "open":
        pytest.fail("pull request #1 is not open: run on a fresh demo")
    wait_for("the first status", lambda: status(admin, 1))

    receipt, count = sign("alice", 1, "Author")
    assert count == 17
    assert receipt.text.count("Authorship") == 17
    wait_for("17 of 51", lambda: "**Signatures: 17 of 51**" in bot_comment(
        admin, 1))
    assert "- Alice Smith signed SOP-002 as Author." in bot_comment(admin, 1)
    mail = httpx.get(f"{MAILPIT}/api/v1/search",
                     params={"query": "subject:receipt"}).json()
    assert any("alice@demo.localhost" in [t["Address"] for t in m["To"]]
               for m in mail["messages"])

    assert sign("bob", 1, "Approver", method="saml")[1] == 17
    assert sign("carol", 1, "QA Representative")[1] == 17

    # The bot fills every table in one commit; the status turns green.
    wait_for("success", lambda: status(admin, 1) == (
        "success", "All 51 signatures; tables filled in"), timeout=180)
    commits = admin.api("GET", f"/repos/{REPO}/pulls/1/commits")
    fills = [c for c in commits if c["commit"]["message"].startswith(
        "Fill in the Approvals tables")]
    assert len(fills) == 1

    # Only Carol may merge.
    assert merge_as(admin, "bob", 1).status_code == 405
    r = merge_as(admin, "carol", 1)
    assert r.status_code == 200, r.text

    code, out, clone = verify_main(tmp_path, capsys)
    assert code == 0, out
    assert "result: OK (17 of 17 documents complete)" in out
    text = (clone / SOP_002).read_text()
    assert re.search(r"\| Approver \| Bob Jones \| Signed electronically "
                     r"\(Approval\), \d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC \|",
                     text)
    # Bob's signatures state his SAML login.
    bobs = subprocess.run(
        ["git", "-C", str(clone), "for-each-ref", "--format=%(refname)",
         "refs/tags/sig/SOP-002/"], capture_output=True, check=True,
        text=True).stdout.split()
    bobs = [t for t in bobs if t.endswith("/approver/p-bob")]
    record = subprocess.run(["git", "-C", str(clone), "cat-file", "tag",
                             bobs[0]], capture_output=True, check=True,
                            text=True).stdout
    assert "\nAuth-Method: saml\n" in record
    assert ("\nAuth-Subject: issuer=" + KEYCLOAK_ISSUER + "; attribute="
            "kc_user_id; value=" + KEYCLOAK_IDS["bob"] + "\n") in record
    tags = subprocess.run(["git", "-C", str(clone), "ls-remote", "--tags",
                           "origin"], capture_output=True, check=True,
                          text=True).stdout.splitlines()
    # The first release's 17 documents (other tests sign other ones).
    released = re.compile(r"refs/tags/(sig|ts)/(QM-001|SOP-0(0[1-9]|1[0-6]))/")
    tags = [t.split("\t")[1] for t in tags if not t.endswith("^{}")]
    tags = [t for t in tags if released.match(t)]
    assert len([t for t in tags if t.startswith("refs/tags/sig/")]) == 51
    assert len([t for t in tags if t.startswith("refs/tags/ts/")]) == 51


def test_scenario_2_revise_sop_002_with_a_substitute(admin, tmp_path,
                                                     capsys):
    number = revise(admin, SOP_002, "sop-002-rev-2", "Clarified the purpose",
                    lambda text: text.replace(
                        "integrity, traceability and compliance",
                        "integrity, traceability, and compliance", 1))
    comment = wait_for("the bot comment", lambda: bot_comment(admin, number))
    assert "**Signatures: 0 of 3**" in comment
    assert ("SOP-002: the Approvals table still shows earlier "
            "signatures.") in comment

    # Bob is away; Dave approves instead.
    sign("alice", number, "Author")
    sign("dave", number, "Approver")
    sign("carol", number, "QA Representative")
    wait_for("success", lambda: status(admin, number) == (
        "success", "All 3 signatures; tables filled in"), timeout=180)
    # A squash merge: one commit on main, exactly the signed content with
    # its table filled in.
    r = merge_as(admin, "carol", number, style="squash")
    assert r.status_code == 200, r.text
    assert len(main_commit(admin)["parents"]) == 1

    code, out, clone = verify_main(tmp_path, capsys)
    assert code == 0, out
    text = (clone / SOP_002).read_text()
    assert "| Approver | Dave Lee | Signed electronically (Approval), " in text
    assert "Bob Jones" not in text.split("**Approvals**")[1].split("##")[0]


def test_merge_styles(admin, tmp_path, capsys):
    """The merge styles that add one commit per pull request to main's
    first-parent history are allowed: a merge commit (Scenario 1), a squash
    commit (Scenario 2), and rebase then a merge commit (here).  Rebase and
    fast-forward, and fast-forward only, would put every draft commit, and
    the bot's, on main itself, so the demo switches them off."""
    number = revise(admin, SOP_003, "sop-003-rev-2", "Added a closing note",
                    lambda text: text.rstrip("\n")
                    + "\n\nThis revision tests the merge styles.\n")
    wait_for("the bot comment", lambda: bot_comment(admin, number))
    sign("alice", number, "Author")
    sign("bob", number, "Approver")
    sign("carol", number, "QA Representative")
    wait_for("success", lambda: status(admin, number) == (
        "success", "All 3 signatures; tables filled in"), timeout=180)
    for style in ("rebase", "fast-forward-only"):
        r = merge_as(admin, "carol", number, style=style)
        assert r.status_code == 405, r.text
        assert "not an allowed merge style" in r.text
    head = admin.api("GET", f"/repos/{REPO}/pulls/{number}")["head"]["sha"]
    r = merge_as(admin, "carol", number, style="rebase-merge")
    assert r.status_code == 200, r.text
    # The pull request's commits are kept as they were, behind the merge.
    parents = [p["sha"] for p in main_commit(admin)["parents"]]
    assert len(parents) == 2 and parents[1] == head

    code, out, clone = verify_main(tmp_path, capsys)
    assert code == 0, out
    assert "This revision tests the merge styles." in (
        clone / SOP_003).read_text()


def test_enroll_shows_alices_institution_identity():
    client = browser()
    forgejo_login_via_keycloak(client, FORGEJO, "alice", "alice-demo")
    page = forgejo_authorize_if_asked(client, client.get(f"{SIGNER}/enroll"))
    assert "Show my institution login identity" in " ".join(
        page.text.split())
    r = client.get(f"{SIGNER}/enroll/oidc")
    r = keycloak_login(client, r, "alice", "alice-demo")
    assert KEYCLOAK_IDS["alice"] in r.text
