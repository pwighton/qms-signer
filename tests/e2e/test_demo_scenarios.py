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

import re
import subprocess

import httpx
import pytest

from tests.support.browser import (browser, forgejo_authorize_if_asked,
                                   forgejo_login_via_keycloak,
                                   keycloak_login)
from tests.support.demo_env import (FORGEJO, KEYCLOAK_ISSUER, MAILPIT, REPO,
                                    SIGNER, needs_demo)
from tests.support.scenario import (admin, bot_comment,  # noqa: F401
                                    main_commit, merge_as, revise, sign,
                                    status, verify_main, wait_for)

pytestmark = needs_demo

SOP_002 = "SOP-002--Document_and_Records_Controls_Procedure.md"
SOP_003 = "SOP-003--Risk_Management_and_Quality_Risk_Management_Procedure.md"
KEYCLOAK_IDS = {"alice": "0a11ce00-0000-4000-8000-000000000001",
                "bob": "0b0b0000-0000-4000-8000-000000000002"}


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
