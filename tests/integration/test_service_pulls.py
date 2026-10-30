"""The pull request check: status, bot comment, and what counts (design
plan, Step 1), against a fake Forgejo and a bare git repository."""

from qms_signer.core.policy import parse_registry
from qms_signer.service.reconcile import (RETIREMENT, STATUS_CONTEXT,
                                          read_marker)

from tests.support.demo import (FIXTURES, QM_001, SOP_002, controlled_text,
                                dump_yaml, registry_with)
from tests.support.service import BASE_URL, FULL

SOP_005 = "SOP-005--Study_Design_Review_Procedure.md"


def _status(h, sha):
    s = h.fake.latest(sha)
    return (s["status"], s["description"]) if s else None


def _open_with(h, files, number=1):
    h.branch(f"topic{number}")
    h.demo.commit(files, "Change")
    return h.open_pull(number)


def test_a_new_document_needs_three_signatures(harness):
    h = harness
    head = _open_with(h, {SOP_002: controlled_text(SOP_002)})
    state = h.check(1)
    assert (state.signed, state.total, state.state) == (0, 3, "pending")
    assert _status(h, head) == ("pending", "0 of 3 signatures")
    status = h.fake.latest(head)
    assert status["context"] == STATUS_CONTEXT
    assert status["target_url"] == f"{BASE_URL}/status/{FULL}/pulls/1"
    [body] = h.fake.bot_comments(1)
    assert "**Signatures: 0 of 3**" in body
    assert "- First check of this pull request." in body
    assert "| Document | Author | Approver | QA Representative |" in body
    page = f"{BASE_URL}/r/{FULL}/pulls/1"
    assert (f"| SOP-002 Document and Records Controls Procedure | "
            f"[Sign]({page}#SOP-002-author-1) | "
            f"[Sign]({page}#SOP-002-approver-1) | "
            f"[Sign]({page}#SOP-002-qa-representative-1) |") in body


def test_nothing_is_posted_again_when_nothing_changed(harness):
    h = harness
    _open_with(h, {SOP_002: controlled_text(SOP_002)})
    h.check(1)
    writes = len(h.fake.writes)
    h.check(1)
    h.worker.sweep(FULL)
    assert len(h.fake.writes) == writes


def test_a_signature_posts_a_new_comment_saying_what_changed(harness):
    h = harness
    _open_with(h, {SOP_002: controlled_text(SOP_002)})
    h.check(1)
    h.demo.sign(SOP_002, "p-bob", "Approver")
    h.push_tags()
    state = h.check(1)
    assert state.signed == 1
    assert _status(h, h.demo.head) == ("pending", "1 of 3 signatures")
    first, second = h.fake.bot_comments(1)
    assert "- Bob Jones signed SOP-002 as Approver." in second
    assert "**Signatures: 1 of 3**" in second
    assert "Bob Jones, 20" in second and " UTC | [Sign]" in second


def test_a_table_filled_by_hand_from_the_signatures_succeeds(harness):
    h = harness
    _open_with(h, {SOP_002: controlled_text(SOP_002)})
    for pid, role in (("p-alice", "Author"), ("p-bob", "Approver"),
                      ("p-carol", "QA Representative")):
        h.demo.sign(SOP_002, pid, role)
    h.push_tags()
    h.demo.fill(SOP_002)  # qms-verify fill, by the author
    head = h.open_pull(1)
    state = h.check(1)
    assert state.state == "success"
    assert _status(h, head) == ("success",
                                "All 3 signatures; tables filled in")


def test_a_change_to_the_document_means_signing_again(harness):
    h = harness
    _open_with(h, {SOP_002: controlled_text(SOP_002)})
    h.demo.sign(SOP_002, "p-bob", "Approver")
    h.push_tags()
    h.check(1)
    h.demo.commit({SOP_002: controlled_text(SOP_002) + "\n"}, "Fix")
    h.open_pull(1)
    state = h.check(1)
    assert state.signed == 0
    last = h.fake.bot_comments(1)[-1]
    assert ("- SOP-002 changed, so its 1 earlier signature no longer "
            "counts.") in last


def test_only_changed_documents_are_counted(harness):
    h = harness
    h.demo.commit({SOP_002: controlled_text(SOP_002)}, "On main")
    h.publish_main()
    _open_with(h, {SOP_005: controlled_text(SOP_005)})
    state = h.check(1)
    assert [d.label for d in state.documents] == ["SOP-005"]


def test_no_controlled_document_means_success_and_no_comment(harness):
    h = harness
    head = _open_with(h, {"README.md": "Notes\n"})
    h.check(1)
    assert _status(h, head) == ("success", "No controlled documents changed")
    assert h.fake.bot_comments(1) == []


def test_deleting_a_controlled_document_fails(harness):
    h = harness
    h.demo.commit({SOP_002: controlled_text(SOP_002)}, "On main")
    h.publish_main()
    h.branch("topic1")
    h.demo.git("rm", "-q", SOP_002)
    h.demo.git("commit", "-q", "-m", "Remove SOP-002")
    head = h.open_pull(1)
    state = h.check(1)
    assert state.state == "failure"
    assert state.documents[0].problems == [RETIREMENT]
    assert _status(h, head)[0] == "failure"
    body = h.fake.bot_comments(1)[-1]
    assert "**Problems** (the status is *failure* until they are fixed):" \
        in body
    assert "retirement procedure" in body


def test_renaming_a_controlled_document_fails(harness):
    h = harness
    h.demo.commit({SOP_002: controlled_text(SOP_002)}, "On main")
    h.publish_main()
    h.branch("topic1")
    h.demo.git("mv", SOP_002, "SOP-002--Renamed.md")
    h.demo.git("commit", "-q", "-m", "Rename")
    h.open_pull(1)
    state = h.check(1)
    assert state.state == "failure"
    assert RETIREMENT in [p for d in state.documents for p in d.problems]


def test_bidirectional_controls_fail_and_block_signing(harness):
    h = harness
    text = controlled_text(SOP_002).replace("## 1.0 PURPOSE",
                                            "## 1.0 PUR‮POSE", 1)
    head = _open_with(h, {SOP_002: text})
    state = h.check(1)
    assert state.state == "failure"
    [problem] = state.documents[0].problems
    assert problem.startswith("this version cannot be signed: it contains "
                              "characters that change the direction of text")
    assert "U+202E RIGHT-TO-LEFT OVERRIDE" in problem
    assert _status(h, head)[0] == "failure"
    assert "| blocked | blocked | blocked |" in h.fake.bot_comments(1)[-1]


def test_zero_width_characters_are_only_warnings(harness):
    h = harness
    text = controlled_text(SOP_002).replace("## 1.0 PURPOSE",
                                            "## 1.0 PUR​POSE", 1)
    _open_with(h, {SOP_002: text})
    state = h.check(1)
    assert state.state == "pending"
    assert [f.codepoint for f in state.documents[0].findings] == ["U+200B"]


def test_a_missing_embedded_image_fails(harness):
    h = harness
    _open_with(h, {QM_001: controlled_text(QM_001)})
    state = h.check(1)
    assert "embedded file media/qm-fig1.png is missing" in \
        state.documents[0].problems


def test_a_document_that_cannot_be_read_fails(harness):
    h = harness
    text = controlled_text(SOP_002).replace("**Document Control**", "", 1)
    _open_with(h, {SOP_002: text})
    state = h.check(1)
    assert state.state == "failure"
    assert "expected one Document Control list" in \
        state.documents[0].problems[0]


def test_placeholder_revision_fails(harness):
    h = harness
    text = controlled_text(SOP_002).replace(
        "- Revision: 1", "- Revision: _(assigned on release)_", 1)
    _open_with(h, {SOP_002: text})
    state = h.check(1)
    assert state.documents[0].problems == [
        "this version cannot be signed: Revision is not filled in"]


def test_a_duplicate_document_id_fails(harness):
    h = harness
    h.demo.commit({SOP_002: controlled_text(SOP_002)}, "On main")
    h.publish_main()
    copy = controlled_text(SOP_002).replace(
        "- Title: Document and Records Controls Procedure",
        "- Title: Copy", 1)
    _open_with(h, {"SOP-099--Copy.md": copy})
    state = h.check(1)
    assert f"{SOP_002} has the same document ID" in \
        state.documents[0].problems


def test_a_registry_change_needs_qa(harness):
    h = harness
    reg = registry_with({"p-dave": {"roles": [
        {"role": "Approver", "kinds": ["sop", "qm"]}]}})
    _open_with(h, {".qms/signers.yaml": dump_yaml(reg)})
    state = h.check(1)
    [doc] = state.documents
    assert (doc.label, doc.kind) == ("QMS-SIGNERS", "qms-config")
    assert [r.role for r in doc.rows] == ["QA Representative"]
    h.demo.sign(".qms/signers.yaml", "p-carol", "QA Representative",
                config_rev="main")
    h.push_tags()
    state = h.check(1)
    assert state.state == "success"


def test_the_policy_comes_from_main_not_the_pull_request(harness):
    h = harness
    # The pull request makes Mallory a QA Representative and signs with
    # her; the registry in force on main does not allow it.
    reg = registry_with({"p-mallory": {"roles": [
        {"role": "QA Representative", "kinds": ["sop"]}]}})
    _open_with(h, {".qms/signers.yaml": dump_yaml(reg),
                   SOP_002: controlled_text(SOP_002)})
    d = h.demo
    blobs = d.in_force()
    d.signer.sign(d.repo, d.head, SOP_002,
                  parse_registry(dump_yaml(reg)).people["p-mallory"],
                  "QA Representative", policy=d.policy(),
                  policy_blob=blobs[".qms/policy.yaml"],
                  registry_blob=d.blob(".qms/signers.yaml"))
    h.push_tags()
    state = h.check(1)
    sop = next(d for d in state.documents if d.label == "SOP-002")
    assert sop.signed == 0
    assert any("registry named in the record" in p and "is not trusted" in p
               for p in sop.problems)


def test_separation_of_duties_is_reported_not_failed(harness):
    h = harness
    reg = registry_with({"p-carol": {"roles": [
        {"role": "QA Representative", "kinds": ["sop", "qm", "qms-config"]},
        {"role": "Author", "kinds": ["sop"]}]}})
    h.demo.commit_config({".qms/signers.yaml": dump_yaml(reg)},
                         "Carol may also write SOPs")
    h.publish_main()
    _open_with(h, {SOP_002: controlled_text(SOP_002)})
    h.demo.sign(SOP_002, "p-carol", "Author")
    h.demo.sign(SOP_002, "p-carol", "QA Representative")
    h.push_tags()
    state = h.check(1)
    assert state.state == "pending" and state.signed == 1
    body = h.fake.bot_comments(1)[-1]
    assert "**Signatures left out:**" in body
    assert "Carol Diaz as QA Representative on SOP-002: separation of " \
        "duties" in body


def test_forks_cannot_be_signed(harness):
    h = harness
    head = _open_with(h, {SOP_002: controlled_text(SOP_002)})
    h.fake.pulls[1]["head"]["repo"]["full_name"] = "someone/obs-qms"
    h.check(1)
    assert _status(h, head)[0] == "failure"
    comment = h.fake.bot_comments(1)[-1]
    assert ("This pull request's changes are on a branch of a fork "
            "(someone/obs-qms), so they cannot be signed.") in comment
    assert "Create a new branch for this commit" in comment


def test_pull_requests_into_other_branches_are_ignored(harness):
    h = harness
    head = _open_with(h, {SOP_002: controlled_text(SOP_002)})
    h.fake.pulls[1]["base"]["ref"] = "drafts"
    assert h.check(1) is None
    assert h.fake.latest(head) is None


def test_the_marker_carries_the_reported_state(harness):
    h = harness
    figure = (FIXTURES / "obs-qms/media/qm-fig1.png").read_bytes()
    _open_with(h, {SOP_002: controlled_text(SOP_002),
                   QM_001: controlled_text(QM_001),
                   "media/qm-fig1.png": figure})
    h.check(1)
    fp, data = read_marker(h.fake.bot_comments(1)[-1])
    assert len(fp) == 16
    assert [d["id"] for d in data["docs"]] == ["QM-001", "SOP-002"]
    assert data["state"] == "pending"


def test_comments_from_others_with_a_marker_are_ignored(harness):
    h = harness
    _open_with(h, {SOP_002: controlled_text(SOP_002)})
    h.check(1)
    fake_body = h.fake.bot_comments(1)[-1]
    h.fake.comments[1].append({"id": 1, "body": fake_body.replace(
        "0 of 3", "3 of 3"), "user": {"id": 99, "login": "mallory"}})
    writes = len(h.fake.writes)
    h.check(1)
    assert len(h.fake.writes) == writes  # still compared with the bot's own


def test_titles_cannot_inject_markdown(harness):
    h = harness
    text = controlled_text(SOP_002).replace(
        "- Title: Document and Records Controls Procedure",
        "- Title: [click](http://evil.example) <!-- x --> | col", 1)
    _open_with(h, {SOP_002: text})
    h.check(1)
    body = h.fake.bot_comments(1)[-1]
    assert "\\[click\\](http://evil.example) \\<!-- x --\\> \\| col" in body


def test_a_webhook_job_runs_the_check(harness):
    h = harness
    from qms_signer.service import db
    head = _open_with(h, {SOP_002: controlled_text(SOP_002)})
    db.enqueue(h.worker.conn, FULL, "pull", 1)
    db.enqueue(h.worker.conn, FULL, "pull", 1)
    h.worker.run_jobs()
    assert _status(h, head) == ("pending", "0 of 3 signatures")
    assert len(h.fake.bot_comments(1)) == 1


def test_the_sweep_finds_every_open_pull_request(harness):
    h = harness
    _open_with(h, {SOP_002: controlled_text(SOP_002)}, number=1)
    h.demo.git("checkout", "-q", "main")
    _open_with(h, {SOP_005: controlled_text(SOP_005)}, number=2)
    states = h.worker.sweep(FULL)
    assert sorted(s.number for s in states) == [1, 2]
    assert len(h.fake.bot_comments(2)) == 1


def test_one_pass_of_the_worker_checks_everything(harness):
    h = harness
    head = _open_with(h, {SOP_002: controlled_text(SOP_002)})
    h.worker.run_once()
    assert _status(h, head) == ("pending", "0 of 3 signatures")
    assert h.sent == []  # main holds only the .qms/ files: nothing to report


def test_forgejo_being_away_does_not_stop_the_worker(harness, caplog):
    h = harness
    h.fake.stop()
    h.worker.run_once()
    assert any("sweep failed" in r.message for r in caplog.records)


def test_two_new_documents_with_one_id_fail(harness):
    h = harness
    _open_with(h, {SOP_002: controlled_text(SOP_002),
                   "SOP-099--Copy.md": controlled_text(SOP_002)})
    state = h.check(1)
    copy = next(d for d in state.documents if d.path == "SOP-099--Copy.md")
    assert f"{SOP_002} has the same document ID" in copy.problems
    assert state.state == "failure"


def test_a_table_from_an_earlier_revision_is_noted(harness):
    h = harness
    text = controlled_text(SOP_002).replace(
        "| Approver |  |  |", "| Approver | Bob Jones | Signed "
        "electronically (Approval), 2026-10-28 14:03:16 UTC |", 1)
    _open_with(h, {SOP_002: text})
    state = h.check(1)
    assert state.state == "pending"  # ignored while signing
    body = h.fake.bot_comments(1)[-1]
    assert ("- SOP-002: the Approvals table still shows earlier "
            "signatures.") in body
