"""Signing with the Forgejo password method (design plan, Steps 3 to 6):
the intent, the re-authentication, the signatures, the receipt and the
fill commit, against a fake Forgejo, a bare git repository and the test
TSA."""

import html
import json
import re
import secrets
import time

import pytest

from qms_signer.core.docparse import parse_document
from qms_signer.core.errors import ToolError
from qms_signer.service import audit, db, intents
from qms_signer.service.app import create_app
from qms_signer.service.auth import base as auth_base

from tests.support.demo import SOP_002, controlled_text, dump_yaml
from tests.support.demo import registry_with
from tests.support.service import FULL

PAGE = f"/r/{FULL}/pulls/1"
SOP_005 = "SOP-005--Study_Design_Review_Procedure.md"
PEOPLE = {"alice": 8, "bob": 9, "carol": 10, "dave": 11, "mallory": 12}


@pytest.fixture
def site(signing_harness):
    h = signing_harness
    for name, uid in PEOPLE.items():
        h.fake.add_account(name, uid, f"{name}-pw", tokens=[f"{name}-tok"])
    h.branch("topic1")
    h.demo.commit({SOP_002: controlled_text(SOP_002)}, "Add SOP-002")
    h.open_pull(1, title="SOP-002")
    h.app = create_app(h.cfg, h.svc)
    h.app.config["TESTING"] = True
    return h


def login(h, name):
    client = h.app.test_client()
    sid = secrets.token_urlsafe(16)
    db.save_session(h.svc.connect(), sid, {
        "user": {"id": PEOPLE[name], "username": name, "name": name},
        "readable": [FULL], "login_at": time.time()}, time.time() + 1800)
    client.set_cookie("qms_signer_session", sid)
    return client


def _csrf(html):
    return re.search(r'name="csrf_token" value="([^"]+)"', html)[1]


def start(h, client, rows):
    """Ticks rows on the signing page and clicks Sign; returns the reply."""
    page = client.get(PAGE).get_data(as_text=True)
    head = re.search(r'name="head" value="([0-9a-f]{40})"', page)[1]
    return client.post(f"{PAGE}/intent", data={
        "csrf_token": _csrf(page), "head": head, "row": rows})


def intent_of(reply):
    return re.search(r"/intent/([0-9a-f]{64})", reply.headers["Location"])[1]


def enter(client, intent_id, **form):
    page = client.get(f"/intent/{intent_id}/forgejo").get_data(as_text=True)
    return client.post(f"/intent/{intent_id}/forgejo",
                       data={"csrf_token": _csrf(page), **form})


def sign(h, name, rows, password=None, code=None):
    """The whole ceremony; returns (client, intent ID, final reply)."""
    client = login(h, name)
    r = start(h, client, rows)
    assert r.status_code == 303, r.get_data(as_text=True)
    intent_id = intent_of(r)
    assert client.get(f"/intent/{intent_id}").status_code == 200
    r = enter(client, intent_id, username=name,
              password=password or f"{name}-pw", code=code or "")
    assert r.status_code == 302, r.get_data(as_text=True)
    r = client.get(r.headers["Location"])  # apply
    return client, intent_id, r


def _text(reply):
    return html.unescape(" ".join(
        re.sub(r"<[^>]+>", " ", reply.get_data(as_text=True)).split()))


# --- the ceremony -----------------------------------------------------------

def test_the_page_offers_a_tick_box_for_each_row_you_can_sign(site):
    html = login(site, "bob").get(PAGE).get_data(as_text=True)
    assert html.count('name="row"') == 1
    assert 'value="SOP-002|Approver"' in html
    assert "Sign the ticked rows" in html


def test_bob_signs_as_approver(site):
    h = site
    client, intent_id, r = sign(h, "bob", ["SOP-002|Approver"])
    assert r.status_code == 302 and r.headers["Location"].endswith("/receipt")
    receipt = _text(client.get(r.headers["Location"]))
    assert "Signed" in receipt
    assert re.search(r"SOP-002 Document and Records Controls Procedure, "
                     r"revision 1 Approver Approval \d{4}-\d\d-\d\d "
                     r"\d\d:\d\d:\d\d UTC", receipt)
    # The tags are in Forgejo (the bare repository) and in the mirror.
    tags = h.remote_git("tag", "-l", "sig/*", "ts/*").split()
    blob = parse_document(SOP_002, controlled_text(SOP_002).encode())
    blob = h.demo.repo.hash_blob(blob.canonical)
    assert tags == [f"sig/SOP-002/{blob}/approver/p-bob",
                    f"ts/SOP-002/{blob}/approver/p-bob"]
    # The Forgejo password has no reply from a third party to keep.
    assert h.remote_git("tag", "-l", "ev/*") == ""
    # The worker counts it.
    state = h.check(1)
    assert state.signed == 1
    # The receipt went to Bob, copied to QA.
    to, subject, body = h.sent[-1]
    assert to == ["bob@demo.localhost", "carol@demo.localhost"]
    assert subject == "qms-signer: receipt for 1 signature"
    assert "If you did not sign these, tell QA and IT security at once." \
        in body
    events = [e["event"] for e in audit.entries(h.svc.connect())]
    assert events == ["intent", "reauth.ok", "signature.created"]
    assert audit.verify(h.svc.connect())[0] == []
    assert db.take_jobs(h.svc.connect()) == [(FULL, "pull", 1)]


def test_the_record_states_the_login(site):
    h = site
    sign(h, "bob", ["SOP-002|Approver"])
    tag = h.remote_git("tag", "-l", "sig/*")
    message = h.remote_git("cat-file", "tag", tag)
    assert "\nAuth-Method: forgejo\n" in message
    assert "\nAuth-Subject: user_id=9\n" in message
    assert "\nAuth-Evidence: none; otp_supplied=no\n" in message
    assert "\nIntent: " in message and "; batch=1/1\n" in message
    assert f"\nHead-Commit: {h.demo.head}\n" in message


def test_three_signatures_then_the_bot_fills_the_table(site):
    h = site
    for name, role in (("alice", "Author"), ("bob", "Approver"),
                       ("carol", "QA Representative")):
        sign(h, name, [f"SOP-002|{role}"])
    state = h.check(1)
    assert state.state == "success"
    head = h.remote_git("rev-parse", "refs/heads/topic1")
    assert head != h.demo.head
    assert h.remote_git("log", "-1", "--format=%an %s", head) == (
        "qms-signer Fill in the Approvals tables")
    filled = h.remote_git("show", f"{head}:{SOP_002}")
    assert "| Approver | Bob Jones | Signed electronically (Approval), " \
        in filled
    status = h.fake.latest(head)
    assert (status["status"], status["description"]) == (
        "success", "All 3 signatures; tables filled in")
    # Only the two columns changed, so the signatures still count.
    doc = parse_document(SOP_002, filled.encode() + b"\n")
    assert doc.canonical.rstrip(b"\n") == parse_document(
        SOP_002, controlled_text(SOP_002).encode()).canonical.rstrip(b"\n")
    assert "table.filled" in [e["event"]
                              for e in audit.entries(h.svc.connect())]


def test_one_login_can_sign_several_documents(site):
    h = site
    h.demo.commit({SOP_005: controlled_text(SOP_005)}, "Add SOP-005")
    h.open_pull(1)
    client, intent_id, r = sign(h, "bob", ["SOP-002|Approver",
                                           "SOP-005|Approver"])
    assert r.headers["Location"].endswith("/receipt")
    messages = [h.remote_git("cat-file", "tag", t)
                for t in h.remote_git("tag", "-l", "sig/*").split()]
    assert sorted(re.search(r"batch=\d/\d", m)[0] for m in messages) == [
        "batch=1/2", "batch=2/2"]
    assert h.sent[-1][1] == "qms-signer: receipt for 2 signatures"


# --- the re-authentication --------------------------------------------------

def test_a_wrong_password_signs_nothing(site):
    h = site
    client = login(h, "bob")
    intent_id = intent_of(start(h, client, ["SOP-002|Approver"]))
    r = enter(client, intent_id, username="bob", password="nope")
    assert r.status_code == 401
    assert "The username, password or code is not correct." in _text(r)
    assert h.remote_git("tag", "-l") == ""
    assert intents.load(h.svc.connect(), intent_id).state == "new"


def test_an_access_token_is_not_a_password(site):
    h = site
    client = login(h, "bob")
    intent_id = intent_of(start(h, client, ["SOP-002|Approver"]))
    r = enter(client, intent_id, username="bob", password="bob-tok")
    assert "That is an access token, not your password." in _text(r)


def test_the_username_must_be_the_identified_one(site):
    h = site
    client = login(h, "bob")
    intent_id = intent_of(start(h, client, ["SOP-002|Approver"]))
    for username in ("dave", "bob@demo.localhost"):
        r = enter(client, intent_id, username=username, password="bob-pw")
        assert "Enter the username you are logged in with." in _text(r)


def test_five_failures_lock_signing_and_alert(site):
    h = site
    client = login(h, "bob")
    intent_id = intent_of(start(h, client, ["SOP-002|Approver"]))
    for _ in range(4):
        assert enter(client, intent_id, username="bob",
                     password="x").status_code == 401
    r = enter(client, intent_id, username="bob", password="x")
    assert r.status_code == 403
    assert ("signing is locked for you for 30 minutes. This incident has "
            "been reported.") in _text(r)
    assert "This incident has been reported." in _text(client.get(PAGE))
    to, subject, body = h.sent[-1]
    assert to == ["carol@demo.localhost", "security@demo.localhost"]
    assert subject == "qms-signer: signing locked for Bob Jones (p-bob)"
    intent = intents.load(h.svc.connect(), intent_id)
    assert body == (
        "Signing is locked for Bob Jones (p-bob) for 30 minutes, after 5 "
        "failed logins within 15 minutes.  If this was not them, someone "
        "may be trying to sign in their name.\n\n"
        "Last failure: Forgejo refused the credentials (401)\n"
        f"Signer registry: {h.cfg.forgejo_url}/{FULL}/src/commit/"
        f"{intent.record['branch_commit']}/.qms/signers.yaml")
    # Even the right password is refused now.
    r = enter(client, intent_id, username="bob", password="bob-pw")
    assert r.status_code == 403
    assert "lockout" in [e["event"] for e in audit.entries(h.svc.connect())]
    # QA unlocks; signing works again.
    assert auth_base.unlock(h.svc.connect(), "bob", by="qa")
    r = enter(client, intent_id, username="bob", password="bob-pw")
    assert r.status_code == 302


def test_two_factor_codes_are_needed_and_used_once(site):
    h = site
    h.fake.add_account("bob", 9, "bob-pw", codes={"123456"})
    client = login(h, "bob")
    intent_id = intent_of(start(h, client, ["SOP-002|Approver"]))
    r = enter(client, intent_id, username="bob", password="bob-pw")
    assert r.status_code == 401  # no code
    r = enter(client, intent_id, username="bob", password="bob-pw",
              code="123456")
    assert r.status_code == 302
    r = client.get(r.headers["Location"])
    tag = h.remote_git("tag", "-l", "sig/*")
    assert "otp_supplied=yes" in h.remote_git("cat-file", "tag", tag)
    # The same code again, for another signing, is refused.
    h.demo.commit({SOP_005: controlled_text(SOP_005)}, "Add SOP-005")
    h.open_pull(1)
    intent_id = intent_of(start(h, client, ["SOP-005|Approver"]))
    r = enter(client, intent_id, username="bob", password="bob-pw",
              code="123456")
    assert "That code has been used already." in _text(r)
    # It is audited, but does not count towards the lockout: only the first
    # attempt, without a code, does.
    conn = h.svc.connect()
    assert [row[0] for row in conn.execute(
        "SELECT reason FROM failures")] == ["Forgejo refused the credentials "
                                           "(401)"]
    assert [e["data"]["reason"] for e in audit.entries(conn)
            if e["event"] == "reauth.fail"][-1] == "two-factor code replayed"


def test_accounts_from_other_login_sources_cannot_use_it(site):
    h = site
    h.fake.add_account("bob", 9, "bob-pw", source_id=2)
    client = login(h, "bob")
    intent_id = intent_of(start(h, client, ["SOP-002|Approver"]))
    r = enter(client, intent_id, username="bob", password="bob-pw")
    assert "signs in through another login system" in _text(r)
    assert h.svc.connect().execute(
        "SELECT COUNT(*) FROM failures").fetchone()[0] == 0


# --- what Step 5 checks again -----------------------------------------------

def test_a_push_after_the_page_was_loaded_is_caught(site):
    h = site
    client = login(h, "bob")
    page = client.get(PAGE).get_data(as_text=True)
    h.demo.commit({SOP_002: controlled_text(SOP_002) + "\n"}, "Edit")
    h.open_pull(1)
    r = client.post(f"{PAGE}/intent", data={
        "csrf_token": _csrf(page), "row": ["SOP-002|Approver"],
        "head": re.search(r'name="head" value="([0-9a-f]{40})"', page)[1]})
    assert r.status_code == 409
    assert "It changed after the page was loaded." in _text(r)


def test_a_push_during_the_login_signs_nothing(site):
    h = site
    client = login(h, "bob")
    intent_id = intent_of(start(h, client, ["SOP-002|Approver"]))
    h.demo.commit({SOP_002: controlled_text(SOP_002) + "\n"}, "Edit")
    h.open_pull(1)
    r = enter(client, intent_id, username="bob", password="bob-pw")
    r = client.get(r.headers["Location"])
    assert r.status_code == 409
    assert "Nothing was signed" in _text(r)
    assert "the pull request changed after you chose what to sign" in \
        _text(r)
    assert h.remote_git("tag", "-l") == ""
    assert intents.load(h.svc.connect(), intent_id).state == "failed"


def test_someone_else_signed_the_row_first(site):
    h = site
    bob = login(h, "bob")
    intent_id = intent_of(start(h, bob, ["SOP-002|Approver"]))
    sign(h, "dave", ["SOP-002|Approver"])
    r = enter(bob, intent_id, username="bob", password="bob-pw")
    r = bob.get(r.headers["Location"])
    assert "every Approver row is signed already" in _text(r)


def test_an_old_login_is_not_used(site):
    h = site
    client = login(h, "bob")
    intent_id = intent_of(start(h, client, ["SOP-002|Approver"]))
    enter(client, intent_id, username="bob", password="bob-pw")
    conn = h.svc.connect()
    intent = intents.load(conn, intent_id)
    auth = dict(intent.auth, time=intent.auth["time"] - 600)
    conn.execute("UPDATE intents SET auth = ?, created = created - 600 "
                 "WHERE id = ?", (json.dumps(auth), intent_id))
    r = client.get(f"/intent/{intent_id}/apply")
    assert "the login is more than 2 minutes old" in _text(r)


def test_an_intent_is_used_once_and_only_by_its_owner(site):
    h = site
    client, intent_id, r = sign(h, "bob", ["SOP-002|Approver"])
    again = client.get(f"/intent/{intent_id}/apply")
    assert again.headers["Location"].endswith("/receipt")
    assert len(h.remote_git("tag", "-l").split()) == 2
    dave = login(h, "dave")
    assert dave.get(f"/intent/{intent_id}").status_code == 404
    assert dave.get(f"/intent/{intent_id}/receipt").status_code == 404


def test_an_expired_intent_starts_again(site):
    h = site
    client = login(h, "bob")
    intent_id = intent_of(start(h, client, ["SOP-002|Approver"]))
    h.svc.connect().execute("UPDATE intents SET expires = 0 WHERE id = ?",
                            (intent_id,))
    r = client.get(f"/intent/{intent_id}")
    assert "This signing has expired or was already used." in _text(r)
    r = client.get(f"/intent/{intent_id}/forgejo")
    assert r.status_code == 302


def test_rows_you_may_not_sign_are_refused(site):
    h = site
    r = start(h, login(h, "bob"), ["SOP-002|QA Representative"])
    assert r.status_code == 409
    assert "You do not hold the QA Representative role" in _text(r)
    r = start(h, login(h, "bob"), ["SOP-099|Approver"])
    assert "SOP-099 is not part of this pull request" in _text(r)


def test_separation_of_duties_across_ticked_rows(site):
    h = site
    reg = registry_with({"p-carol": {"roles": [
        {"role": "QA Representative", "kinds": ["sop", "qm", "qms-config"]},
        {"role": "Author", "kinds": ["sop"]}]}})
    h.demo.git("checkout", "-q", "main")
    h.demo.commit_config({".qms/signers.yaml": dump_yaml(reg)},
                         "Carol may also write SOPs")
    h.publish_main()
    h.push_tags()
    h.demo.git("checkout", "-q", "topic1")
    h.demo.git("merge", "-q", "main", "-m", "Merge main")
    h.open_pull(1)
    r = start(h, login(h, "carol"), ["SOP-002|Author",
                                     "SOP-002|QA Representative"])
    assert r.status_code == 409
    assert ("You signed as Author, so you cannot also sign as QA "
            "Representative") in _text(r)


def test_one_row_per_login_when_qa_says_so(site):
    h = site
    h.cfg.auth.max_items_per_reauth = 1
    h.demo.commit({SOP_005: controlled_text(SOP_005)}, "Add SOP-005")
    h.open_pull(1)
    r = start(h, login(h, "bob"), ["SOP-002|Approver", "SOP-005|Approver"])
    assert "One login may sign at most 1 rows" in _text(r)


# --- failures after the login -----------------------------------------------

def test_an_unreachable_tsa_signs_nothing(site):
    h = site
    h.cfg.tsa_urls = ["http://127.0.0.1:9/nothing-here"]
    client, intent_id, r = sign(h, "bob", ["SOP-002|Approver"])
    assert "the timestamping authority could not be reached" in _text(r)
    assert h.remote_git("tag", "-l") == ""
    assert h.svc.mirrors[FULL].local_tags() == {}


def test_a_refused_push_leaves_nothing_behind(site):
    h = site
    hook = h.remote / "hooks" / "pre-receive"
    hook.write_text("#!/bin/sh\necho protected >&2\nexit 1\n")
    hook.chmod(0o755)
    client, intent_id, r = sign(h, "bob", ["SOP-002|Approver"])
    assert "Forgejo did not accept the signatures" in _text(r)
    assert h.svc.mirrors[FULL].local_tags() == {}
    assert "push.fail" in [e["event"] for e in audit.entries(h.svc.connect())]


def _break_push(h, monkeypatch, *, lands, can_ask=True):
    """Makes the service's push report an error.  `lands`: Forgejo took the
    push first and only its reply was lost.  `can_ask`: Forgejo can still
    be asked which tags it has, after the push."""
    repo = h.svc.mirrors[FULL].repo
    real = repo.run
    pushed = []

    def run(*args, **kw):
        if args[0] == "push":
            pushed.append(True)
            if lands:
                real(*args, **kw)
            raise ToolError("git push: the remote end hung up unexpectedly")
        if args[0] == "ls-remote" and pushed and not can_ask:
            raise ToolError("git ls-remote: could not connect")
        return real(*args, **kw)
    monkeypatch.setattr(repo, "run", run)


def test_a_lost_reply_to_a_push_that_landed_still_signs(site, monkeypatch):
    h = site
    _break_push(h, monkeypatch, lands=True)
    client, intent_id, r = sign(h, "bob", ["SOP-002|Approver"])
    assert r.status_code == 302 and r.headers["Location"].endswith("/receipt")
    assert len(h.remote_git("tag", "-l", "sig/*", "ts/*").split()) == 2
    assert len(h.svc.mirrors[FULL].local_tags()) == 2
    events = [e["event"] for e in audit.entries(h.svc.connect())]
    assert events == ["intent", "reauth.ok", "signature.created"]
    assert h.sent[-1][1] == "qms-signer: receipt for 1 signature"


def test_a_push_whose_outcome_cannot_be_checked_alerts_qa(site, monkeypatch):
    h = site
    _break_push(h, monkeypatch, lands=False, can_ask=False)
    client, intent_id, r = sign(h, "bob", ["SOP-002|Approver"])
    assert r.status_code == 503
    assert "Not known yet" in _text(r)
    assert "Forgejo could not be asked whether your signatures arrived" \
        in _text(r)
    assert h.svc.mirrors[FULL].local_tags() == {}
    to, subject, body = h.sent[-1]
    assert to == ["carol@demo.localhost"]
    assert subject == "qms-signer: a signing's outcome is not known"
    assert "/approver/p-bob" in body
    entry = list(audit.entries(h.svc.connect()))[-1]
    assert entry["event"] == "push.unconfirmed"
    assert len(entry["data"]["tags"]) == 2
    assert intents.load(h.svc.connect(), intent_id).state == "failed"


def test_a_service_key_not_in_allowed_signers_signs_nothing(site, rogue_key):
    h = site
    h.cfg.signing.key_file = rogue_key.path
    client, intent_id, r = sign(h, "bob", ["SOP-002|Approver"])
    assert "the service's key is not in .qms/allowed_signers" in _text(r)


def test_a_registry_change_is_signed_whole_by_qa(site):
    h = site
    reg = registry_with({"p-dave": {"roles": [
        {"role": "Approver", "kinds": ["sop", "qm"]}]}})
    h.demo.commit({".qms/signers.yaml": dump_yaml(reg)}, "Dave approves QM")
    h.open_pull(1)
    sign(h, "carol", ["QMS-SIGNERS|QA Representative"])
    tags = h.remote_git("tag", "-l", "sig/QMS-SIGNERS/*")
    message = h.remote_git("cat-file", "tag", tags)
    assert "\nCanonical-Form: whole-file\n" in message
    assert "\nRevision:" not in message


# --- the audit log ----------------------------------------------------------

def test_a_changed_audit_entry_breaks_the_chain(site):
    h = site
    sign(h, "bob", ["SOP-002|Approver"])
    conn = h.svc.connect()
    assert audit.verify(conn)[0] == []
    conn.execute("UPDATE audit SET data = '{}' WHERE id = 2")
    problems, count, _ = audit.verify(conn)
    assert problems == ["entry 2 has been changed"]
    conn.execute("DELETE FROM audit WHERE id = 1")
    problems, _, _ = audit.verify(conn)
    assert "entry 1 is missing (next is 2)" in problems


def test_the_fill_commit_waits_if_the_author_pushes_first(site):
    h = site
    from qms_signer.service import fillcommit
    from qms_signer.service.reconcile import evaluate_pull
    for name, role in (("alice", "Author"), ("bob", "Approver"),
                       ("carol", "QA Representative")):
        sign(h, name, [f"SOP-002|{role}"])
    mirror = h.svc.mirrors[FULL]
    mirror.fetch_pull(1)
    state = evaluate_pull(mirror, 1, mirror.pull_head(1))
    h.demo.commit({"README.md": "Notes\n"}, "Author's push")
    h.open_pull(1)
    assert fillcommit.fill(mirror, state, "topic1", "qms-signer <q@x>") \
        is None
    assert h.remote_git("rev-parse", "refs/heads/topic1") == h.demo.head
    # The next check fills on top of the author's commit.
    assert h.check(1).state == "success"
