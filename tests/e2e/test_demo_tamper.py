"""The walkthrough's Scenario 3, end to end in the running demo: what
happens when someone tries to get around the signatures.

- The wrong person at the login: Keycloak refuses another person's
  password, and the service refuses and reports another person's login.
- A document changed after it was signed: the signatures stop counting.
- A table filled in by hand: it is not a signature.
- An unsigned change merged by the site administrator
  (demo/scripts/tamper-force-merge.sh): QA is told, and undoes it.
- A signature tag deleted by the site administrator
  (demo/scripts/tamper-delete-tag.sh): the service pushes it back and
  tells QA and IT security.

Mallory, who has no signing rights, is in test_demo_m3.py.  These tests
run after the scenarios in test_demo_scenarios.py (pytest runs the files in
name order) and leave main as they found it.
"""

import base64
import re
import subprocess

from tests.support.browser import (browser, forgejo_login_via_keycloak,
                                   keycloak_login)
from tests.support.demo_env import FORGEJO, REPO, needs_demo
from tests.support.scenario import (admin, bot_comment,  # noqa: F401
                                    demo_script, emails, forced_login,
                                    merge_as, revise, sign, status,
                                    verify_main, wait_for)

pytestmark = needs_demo

SOP_005 = "SOP-005--Study_Design_Review_Procedure.md"
SOP_006 = "SOP-006--Outsourced_Activities_Procedure.md"


def edit(admin, path, branch, user, change, message, new_branch=None):
    """A person changes a file in Forgejo's editor."""
    url = f"/repos/{REPO}/contents/{path}"
    current = admin.api("GET", f"{url}?ref={branch}")
    text = base64.b64decode(current["content"]).decode()
    body = {"branch": branch, "sha": current["sha"], "message": message,
            "content": base64.b64encode(change(text).encode()).decode()}
    if new_branch:
        body["new_branch"] = new_branch
    admin.api("PUT", url, body, sudo=user)


def close(admin, number):
    admin.api("PATCH", f"/repos/{REPO}/pulls/{number}", {"state": "closed"})


def test_the_wrong_person_cannot_sign_and_a_change_undoes_signatures(admin):
    number = revise(admin, SOP_005, "sop-005-rev-2", "Reworded the scope",
                    lambda text: text + "\nA sentence added in revision 2.\n")
    wait_for("the bot comment", lambda: bot_comment(admin, number))
    sign("alice", number, "Author")

    # In Bob's browser, with Bob logged in at Keycloak, Carol types her own
    # password.  Keycloak asks for Bob's and nobody else's, so it refuses;
    # the service never hears of it.
    alerts = len(emails("wrong person"))
    client, page, _ = forced_login("bob", number, "Approver")
    r = keycloak_login(client, page, "bob", "carol-demo")
    assert "kc-form-login" in r.text and "Invalid" in r.text
    assert len(emails("wrong person")) == alerts

    # Bob's Keycloak session has ended, but he is still logged in to
    # Forgejo.  Carol logs in at the forced login with her own name and
    # password: Keycloak accepts her, and the service sees it is not Bob.
    client = browser()
    forgejo_login_via_keycloak(client, FORGEJO, "bob", "bob-demo")
    keycloak = re.compile(r"KEYCLOAK|AUTH_SESSION|KC_")
    for cookie in list(client.cookies.jar):
        if keycloak.match(cookie.name):
            client.cookies.jar.clear(cookie.domain, cookie.path, cookie.name)
    client, page, _ = forced_login("bob", number, "Approver", client=client)
    r = keycloak_login(client, page, "carol", "carol-demo")
    assert "The institution login was made by someone else." in " ".join(
        r.text.split())
    found = emails("wrong person")
    assert len(found) == alerts + 1
    alert = found[0]
    assert alert["Subject"] == ("qms-signer: wrong person at a signing "
                                "login for Bob Jones (p-bob)")
    assert {t["Address"] for t in alert["To"]} == {
        "carol@demo.localhost", "security@demo.localhost"}
    assert "Nothing was signed." in alert["Text"]
    wait_for("1 of 3", lambda: "**Signatures: 1 of 3**" in bot_comment(
        admin, number))

    # Bob signs himself; then Alice changes the document.
    sign("bob", number, "Approver")
    wait_for("2 of 3", lambda: "**Signatures: 2 of 3**" in bot_comment(
        admin, number))
    edit(admin, SOP_005, "sop-005-rev-2", "alice",
         lambda text: text + "\nAdded after Bob signed.\n", "One more line")
    comment = wait_for("the change", lambda: "**Signatures: 0 of 3**" in (
        c := bot_comment(admin, number)) and c)
    assert ("- SOP-005 changed, so its 2 earlier signatures no longer "
            "count.") in comment
    assert status(admin, number) == ("pending", "0 of 3 signatures")
    close(admin, number)


def test_a_table_filled_in_by_hand_is_not_a_signature(admin):
    """Mallory writes names and dates into the Approvals table herself."""
    def typed(text):
        text = text.rstrip("\n") + "\n\nA change by Mallory.\n"
        return re.sub(
            r"\| (Author|Approver|QA Representative) \| [^|]+ \| [^|]+ \|",
            lambda m: f"| {m[1]} | Mallory Grey | Signed electronically, "
                      "2026-12-01 |", text)

    edit(admin, SOP_006, "main", "mallory", typed, "SOP-006: typed table",
         new_branch="sop-006-typed")
    number = admin.api("POST", f"/repos/{REPO}/pulls", {
        "title": "SOP-006: typed table", "head": "sop-006-typed",
        "base": "main"}, sudo="mallory")["number"]
    comment = wait_for("the bot comment", lambda: bot_comment(admin, number))
    assert "**Signatures: 0 of 3**" in comment
    assert ("SOP-006: the Approvals table still shows earlier signatures.  "
            "They are not part of what is signed") in comment
    assert status(admin, number) == ("pending", "0 of 3 signatures")
    # Carol, though she may merge, cannot merge this.
    assert merge_as(admin, "carol", number).status_code == 405
    close(admin, number)


def test_an_unsigned_change_forced_into_main_is_reported_and_undone(
        admin, tmp_path, capsys):
    found = len(emails("problems found"))
    fixed = len(emails("problems fixed"))
    out = demo_script("tamper-force-merge.sh")
    assert "merged #" in out
    wait_for("the alert", lambda: len(emails("problems found")) > found)
    alert = emails("problems found")[0]
    assert [t["Address"] for t in alert["To"]] == ["carol@demo.localhost"]
    assert "during the check of the controlled branch" in alert["Text"]
    assert "- SOP-004: only 0 of 3 required signatures" in alert["Text"]
    code, out, _ = verify_main(tmp_path / "forced", capsys)
    assert code == 1 and "SOP-004  INCOMPLETE" in out

    # QA puts the signed revision back.  Its content is what was signed,
    # so the signatures count again and nobody signs anything.
    out = demo_script("tamper-revert.sh")
    number = int(re.search(r"opened pull request #(\d+)", out)[1])
    wait_for("success", lambda: status(admin, number) == (
        "success", "All 3 signatures; tables filled in"))
    r = merge_as(admin, "carol", number)
    assert r.status_code == 200, r.text
    wait_for("the all-clear", lambda: len(emails("problems fixed")) > fixed)
    code, out, _ = verify_main(tmp_path / "undone", capsys)
    assert code == 0, out
    # The site administrator is no longer in the team that may merge.
    teams = {t["name"]: t["id"] for t in admin.api(
        "GET", "/orgs/demo-institute/teams")}
    members = admin.api("GET", f"/teams/{teams['qa']}/members")
    assert [m["login"] for m in members] == ["carol"]


def test_a_deleted_signature_tag_is_pushed_back(admin):
    def there(tag):
        return bool(subprocess.run(
            ["git", "ls-remote", "--tags", f"{FORGEJO}/{REPO}.git",
             f"refs/tags/{tag}"], capture_output=True, text=True,
            check=True).stdout.strip())

    found = len(emails("problems found"))
    out = demo_script("tamper-delete-tag.sh")
    tag = re.search(r"deleted the tag (sig/\S+),", out)[1]
    assert not there(tag)
    wait_for("the tag", lambda: there(tag))
    wait_for("the alert", lambda: len(emails("problems found")) > found)
    alert = emails("problems found")[0]
    assert {t["Address"] for t in alert["To"]} == {
        "carol@demo.localhost", "security@demo.localhost"}
    assert (f"- {tag} is missing in Forgejo (pushed again from the "
            "service's copy)") in alert["Text"]
    # The protection is back, so the settings check still passes
    # (test_m7_operations.py).
    rules = admin.api("GET", f"/repos/{REPO}/tag_protections")
    assert [r["whitelist_usernames"] for r in rules
            if r["name_pattern"] == "sig/*"] == [["qms-bot"]]
