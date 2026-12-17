"""The checks of the controlled branch and of the signature tags, and the
alerts they send (design plan, Step 8)."""

from tests.support.demo import SOP_002, controlled_text
from tests.support.service import FULL


def _subjects(h):
    return [subject for _, subject, _ in h.sent]


def test_genesis_is_clean_and_sends_nothing(harness):
    h = harness
    problems, tag_problems = h.worker.check_branch(FULL)
    assert (problems, tag_problems) == ([], [])
    assert h.sent == []


def test_unsigned_content_on_main_alerts_qa_once(harness):
    h = harness
    # As if someone force-merged an unsigned document.
    h.demo.commit({SOP_002: controlled_text(SOP_002)}, "Unsigned")
    h.publish_main()
    problems, _ = h.worker.check_branch(FULL)
    assert "SOP-002: only 0 of 3 required signatures" in problems
    [(to, subject, body)] = h.sent
    assert to == ["carol@demo.localhost"]
    assert subject == f"qms-signer: problems found in {FULL}"
    assert "- SOP-002: only 0 of 3 required signatures" in body
    assert f"Branch main at {h.demo.head}." in body
    h.worker.check_branch(FULL)
    assert len(h.sent) == 1  # the same problems are not sent again


def test_a_fix_sends_a_resolved_alert(harness):
    h = harness
    h.demo.commit({SOP_002: controlled_text(SOP_002)}, "Unsigned")
    h.publish_main()
    h.worker.check_branch(FULL)
    h.demo.git("rm", "-q", SOP_002)
    h.demo.git("commit", "-q", "-m", "Revert")
    h.publish_main()
    h.worker.check_branch(FULL)
    assert _subjects(h) == [f"qms-signer: problems found in {FULL}",
                            f"qms-signer: problems fixed in {FULL}"]
    assert "- SOP-002: only 0 of 3 required signatures" in h.sent[1][2]


def test_a_hand_typed_table_on_main_is_reported(harness):
    h = harness
    text = controlled_text(SOP_002).replace(
        "| Approver |  |  |",
        "| Approver | Bob Jones | Signed electronically (Approval), "
        "2026-10-28 14:03:16 UTC |", 1)
    h.demo.commit({SOP_002: text}, "Typed")
    h.publish_main()
    problems, _ = h.worker.check_branch(FULL)
    assert any("no valid signature fills it" in p for p in problems)


def test_a_signed_and_filled_document_on_main_is_clean(harness):
    h = harness
    h.demo.commit({SOP_002: controlled_text(SOP_002)}, "Release")
    for pid, role in (("p-alice", "Author"), ("p-bob", "Approver"),
                      ("p-carol", "QA Representative")):
        h.demo.sign(SOP_002, pid, role)
    h.demo.fill(SOP_002)
    h.publish_main()
    h.push_tags()
    assert h.worker.check_branch(FULL) == ([], [])


def test_an_unsigned_registry_change_is_reported(harness):
    h = harness
    h.demo.commit({".qms/signers.yaml": b"version: 1\npeople: []\n"},
                  "Unsigned registry")
    h.publish_main()
    problems, _ = h.worker.check_branch(FULL)
    assert any(p.startswith("change to .qms/signers.yaml in ")
               and "is not believed" in p for p in problems)


def _signed_main(h):
    h.demo.commit({SOP_002: controlled_text(SOP_002)}, "Release")
    for pid, role in (("p-alice", "Author"), ("p-bob", "Approver"),
                      ("p-carol", "QA Representative")):
        h.demo.sign(SOP_002, pid, role)
    h.demo.fill(SOP_002)
    h.publish_main()
    h.push_tags()
    h.worker.check_branch(FULL)


def test_a_deleted_tag_alerts_qa_and_security(harness):
    h = harness
    _signed_main(h)
    tag = h.demo.git("tag", "-l", "sig/SOP-002/*/approver/*")
    h.demo.git("--git-dir", str(h.remote), "tag", "-d", tag)
    _, tag_problems = h.worker.check_branch(FULL)
    assert tag_problems == [f"{tag} is missing in Forgejo (pushed again "
                            "from the service's copy)"]
    to, subject, body = h.sent[-1]
    assert to == ["carol@demo.localhost", "security@demo.localhost"]
    assert f"- {tag} is missing in Forgejo" in body
    assert h.remote_git("tag", "-l", tag) == tag  # it is back
    # The next check finds nothing missing, and says so.
    assert h.worker.check_branch(FULL) == ([], [])
    assert h.sent[-1][1] == f"qms-signer: problems fixed in {FULL}"


def test_a_replaced_tag_is_reported_and_the_mirror_keeps_its_copy(harness):
    h = harness
    _signed_main(h)
    tag = h.demo.git("tag", "-l", "sig/SOP-002/*/approver/*")
    original = h.mirror.repo.ref(f"refs/tags/{tag}").oid
    h.demo.git("--git-dir", str(h.remote), "update-ref", f"refs/tags/{tag}",
               h.demo.head)
    _, tag_problems = h.worker.check_branch(FULL)
    assert tag_problems == [f"{tag} in Forgejo differs from the service's "
                            "copy"]
    assert h.mirror.repo.ref(f"refs/tags/{tag}").oid == original


def test_new_tags_are_fetched_into_the_mirror(harness):
    h = harness
    _signed_main(h)
    assert len(h.mirror.local_tags()) == 9  # three each of sig/, ts/, ev/
