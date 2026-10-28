"""The verifier against real git repositories, SSH keys and a local TSA.

These are the design plan's verifier integration cases that milestone M1
covers.  The trust chain, the Table content check on `main` and `qms-verify
report` arrive in M2.
"""

from datetime import timedelta

import pytest

from qms_signer.core import tsa
from qms_signer.core.sshsig import fingerprint
from qms_signer.core.tagformat import (SigTagName, build_tag_payload,
                                       format_token_message)
from tests.support.demo import (FIXTURES, POLICY, QM_001, SOP_002, TAGGER,
                                dump_yaml, now, registry_with, to_list_header)

SIGNERS = (("p-alice", "Author"), ("p-bob", "Approver"),
           ("p-carol", "QA Representative"))


def sign_all(demo, path=SOP_002):
    return [demo.sign(path, pid, role) for pid, role in SIGNERS]


def errors(doc):
    return [e for s in doc.signatures for e in s.errors]


def assert_error(doc, text):
    assert any(text in e for e in errors(doc)), errors(doc)


def test_complete_document(demo):
    sign_all(demo)
    # Signed, but on main the table must also show the signatures.
    (doc,) = demo.verify().documents
    assert doc.signed and not doc.complete
    demo.fill(SOP_002)
    result = demo.verify()
    assert result.ok, result
    assert result.trust_mode == "genesis" and result.trust_warning is None
    (doc,) = result.documents
    assert doc.complete and doc.doc_id == "SOP-002"
    assert [r.filled_by.person_id for r in doc.rows] == [
        "p-alice", "p-bob", "p-carol"]
    assert all(s.valid and s.gen_time for s in doc.signatures)


def test_unsigned_document_is_incomplete(demo):
    result = demo.verify()
    assert not result.ok
    assert all(r.filled_by is None for r in result.documents[0].rows)


def test_a_change_after_signing_needs_new_signatures(demo):
    sign_all(demo)
    text = (demo.path / SOP_002).read_text()
    demo.commit({SOP_002: text.replace("systematic approach",
                                       "systematic, documented approach")},
                "Edit")
    doc = demo.document(SOP_002)
    assert not doc.complete and doc.signatures == []
    # The old signatures still describe the old content.
    assert demo.document(SOP_002, rev="HEAD~1").complete


def test_filling_the_approvals_table_keeps_the_signatures(demo):
    sign_all(demo)
    text = (demo.path / SOP_002).read_text()
    filled = text.replace(
        "| Author |  |  |",
        "| Author | Alice Smith | Signed electronically (Authorship), "
        "2026-10-28 14:01:07 UTC |")
    demo.commit({SOP_002: filled}, "Fill table")
    assert demo.document(SOP_002).complete


def test_canonical_form_not_already_in_git(demo):
    # The committed file already has a name in its table, so its canonical
    # form is not a blob in the repository until the signer stores it.
    text = (demo.path / SOP_002).read_text()
    demo.commit({SOP_002: text.replace("| Author |  |  |",
                                       "| Author | typed by hand | x |")},
                "Typed")
    sign_all(demo)
    assert demo.document(SOP_002).complete


def test_wrong_path(demo):
    demo.sign(SOP_002, "p-alice", "Author",
              overrides={"path": "SOP-009--Elsewhere.md"})
    assert_error(demo.document(SOP_002), "signed as SOP-009--Elsewhere.md")


def test_revision_and_title_must_match(demo):
    demo.sign(SOP_002, "p-alice", "Author", overrides={"revision": "2"})
    demo.sign(SOP_002, "p-bob", "Approver", overrides={"title": "Other"})
    doc = demo.document(SOP_002)
    assert_error(doc, "Revision differs")
    assert_error(doc, "Title differs")


def test_lookalike_tags(demo):
    blob = demo.repo.hash_blob(
        demo.repo.cat_blob(demo.blob(SOP_002)))  # table is blank
    demo.sign(SOP_002, "p-carol", "QA Representative",
              tag_name=SigTagName("SOP-002", blob, "approver", "p-carol"))
    demo.sign(SOP_002, "p-alice", "Author",
              tag_name=SigTagName("SOP-002", blob, "author", "p-bob"))
    doc = demo.document(SOP_002)
    assert_error(doc, "the tag name's role differs from the record")
    assert_error(doc, "the tag name and the signature record disagree")
    assert not any(s.valid for s in doc.signatures)


def test_tag_pointing_at_other_content(demo):
    blob = demo.blob(SOP_002)  # the table is blank, so this is canonical
    demo.sign(SOP_002, "p-alice", "Author", canonical=b"other content\n",
              tag_name=SigTagName("SOP-002", blob, "author", "p-alice"))
    doc = demo.document(SOP_002)
    assert_error(doc, "does not point at the blob in its name")
    assert_error(doc, "Content-SHA256 differs")


def test_missing_timestamp_tag(demo):
    demo.sign(SOP_002, "p-alice", "Author", skip_ts=True)
    doc = demo.document(SOP_002)
    assert_error(doc, "no timestamp tag")
    assert doc.signatures[0].gen_time is None


def test_timestamp_over_other_bytes(demo):
    demo.sign(SOP_002, "p-alice", "Author", ts_data=b"something else")
    assert_error(demo.document(SOP_002), "timestamp token does not verify")


def test_skew_between_tsa_time_and_signed_at(demo):
    demo.sign(SOP_002, "p-alice", "Author",
              overrides={"signed_at": now() - timedelta(hours=1)})
    assert_error(demo.document(SOP_002), "limit 120 s")


def test_a_key_not_in_allowed_signers(demo, rogue_key):
    demo.sign(SOP_002, "p-alice", "Author", key_path=rogue_key.path,
              fingerprint=fingerprint(rogue_key.path.with_suffix(".pub")))
    assert_error(demo.document(SOP_002), "SSH signature does not verify")


def test_record_naming_another_key(demo):
    demo.sign(SOP_002, "p-alice", "Author",
              fingerprint="SHA256:" + "A" * 43)
    assert_error(demo.document(SOP_002), "but the record names")


def test_a_record_changed_after_signing(demo, signer):
    name = demo.sign(SOP_002, "p-bob", "Approver")
    ref = f"refs/tags/{name.sig}"
    raw = demo.repo.cat_tag(demo.git("rev-parse", ref))
    forged = raw.replace(b"pulls/1\n", b"pulls/2\n", 1)
    assert forged != raw
    forged_oid = demo.repo.mktag(forged)
    demo.git("update-ref", ref, forged_oid)
    doc = demo.document(SOP_002)
    assert_error(doc, "timestamp tag does not point at this signature")

    # Even with a fresh timestamp over the changed tag, the SSH signature
    # no longer matches what it covers.
    token = tsa.request_token(signer.tsa_url, forged)
    ts = build_tag_payload(forged_oid, "tag", name.ts, TAGGER, now(),
                           format_token_message(token))
    demo.git("update-ref", f"refs/tags/{name.ts}", demo.repo.mktag(ts))
    doc = demo.document(SOP_002)
    assert doc.signatures[0].gen_time is not None
    assert_error(doc, "SSH signature does not verify")


def test_signer_not_valid_at_tsa_time(make_demo):
    demo = make_demo(registry=registry_with(
        {"p-bob": {"valid_until": "2026-02-01T00:00:00Z"}}))
    demo.sign(SOP_002, "p-bob", "Approver")
    assert_error(demo.document(SOP_002), "could not sign at TSA time")


def test_retroactive_revocation(demo):
    sign_all(demo)
    assert demo.document(SOP_002).complete
    revoked = registry_with({})
    revoked["revoked"] = [{"id": "p-bob", "since": "2026-01-01T00:00:00Z",
                           "reason": "account compromised"}]
    demo.commit_config({".qms/signers.yaml": dump_yaml(revoked)},
                       "Revoke Bob")
    doc = demo.document(SOP_002)
    assert not doc.complete
    assert_error(doc, "is revoked from 2026-01-01T00:00:00Z until further "
                      "notice: account compromised")


def test_a_closed_revocation_leaves_later_signatures_valid(demo):
    revoked = registry_with({})
    revoked["revoked"] = [{"id": "p-bob", "since": "2026-01-01T00:00:00Z",
                           "until": "2026-02-01T00:00:00Z",
                           "reason": "phished; credentials reset"}]
    demo.commit_config({".qms/signers.yaml": dump_yaml(revoked)},
                       "Revoke, reinstate")
    assert all(e.accepted for e in demo.chain().events)
    sign_all(demo)
    assert demo.document(SOP_002).complete


def test_role_not_held_for_this_kind(make_demo):
    demo = make_demo(docs=(SOP_002, QM_001))
    demo.sign(QM_001, "p-dave", "Approver")  # Dave approves SOPs only
    demo.sign(SOP_002, "p-mallory", "Approver")  # Mallory has no roles
    assert_error(demo.document(QM_001),
                 "does not hold Approver for documents of kind qm")
    assert_error(demo.document(SOP_002), "p-mallory does not hold Approver")


def test_meaning_and_role_must_come_from_the_policy(demo):
    demo.sign(SOP_002, "p-alice", "Author", overrides={"meaning": "Review"})
    demo.sign(SOP_002, "p-bob", "Approver", overrides={"role": "Reviewer"})
    doc = demo.document(SOP_002)
    assert_error(doc, "Meaning or Statement differ from the policy")
    assert_error(doc, "role 'Reviewer' is not in the policy")


def test_auth_subject_must_be_the_signer(demo):
    demo.sign(SOP_002, "p-bob", "Approver",
              overrides={"auth_subject": "iss=http://x; sub=someone"})
    assert_error(demo.document(SOP_002), "Auth-Subject is not one of")


def test_forgejo_password_signature(demo):
    demo.sign(SOP_002, "p-bob", "Approver", overrides={
        "auth_method": "forgejo", "auth_subject": "user_id=9",
        "auth_evidence": "none; otp_supplied=yes"})
    demo.sign(SOP_002, "p-carol", "QA Representative", overrides={
        "auth_method": "forgejo", "auth_subject": "user_id=9",  # Bob's
        "auth_evidence": "none; otp_supplied=no"})
    doc = demo.document(SOP_002)
    bob, carol = sorted(doc.signatures, key=lambda s: s.person_id)
    assert bob.valid, bob.errors
    assert not carol.valid
    assert_error(doc, "Auth-Subject is not one of")


def test_auth_method_must_be_allowed(make_demo):
    demo = make_demo(policy={**POLICY, "methods_allowed": ["saml"]})
    demo.sign(SOP_002, "p-bob", "Approver")
    assert_error(demo.document(SOP_002), "does not allow oidc")


def test_signature_naming_an_untrusted_registry(demo):
    # An unsigned registry change is merged; a signature that names it is
    # not valid, because that version was never believed.
    demo.commit({".qms/signers.yaml": dump_yaml(registry_with(
        {"p-dave": {"legal_name": "David Lee"}}))}, "Rename Dave, unsigned")
    unsigned = demo.blob(".qms/signers.yaml")
    demo.signer.sign(demo.repo, demo.head, SOP_002,
                     demo.registry().people["p-bob"], "Approver",
                     policy=demo.policy(),
                     policy_blob=demo.in_force()[".qms/policy.yaml"],
                     registry_blob=unsigned)
    doc = demo.document(SOP_002)
    assert_error(doc, f".qms/signers.yaml version {unsigned[:12]} is not "
                      "trusted")


def test_policy_requires_a_qa_row_the_table_dropped(demo):
    text = (demo.path / SOP_002).read_text()
    demo.commit({SOP_002: text.replace("| QA Representative |  |  |\n", "")},
                "Drop the QA row")
    sign_all(demo)
    doc = demo.document(SOP_002)
    assert (doc.rows[-1].role, doc.rows[-1].source) == ("QA Representative",
                                                        "policy")
    assert doc.signed  # Carol's signature fills the policy's row ...
    assert not doc.complete  # ... but the table cannot show it
    assert any("has no row for the QA Representative" in e
               for e in doc.errors)


def test_second_approver_row_needs_a_second_person(demo):
    text = (demo.path / SOP_002).read_text()
    demo.commit({SOP_002: text.replace("| Approver |  |  |\n",
                                       "| Approver |  |  |\n" * 2)},
                "Two approvers")
    sign_all(demo)
    doc = demo.document(SOP_002)
    assert not doc.complete  # Bob fills one Approver row only
    demo.sign(SOP_002, "p-dave", "Approver")
    doc = demo.document(SOP_002)
    assert doc.complete
    assert [r.filled_by.person_id for r in doc.rows if r.role == "Approver"
            ] == ["p-bob", "p-dave"]


ALICE_ALSO_APPROVES = {"p-alice": {"roles": [
    {"role": "Author", "kinds": ["sop"]},
    {"role": "Approver", "kinds": ["sop"]},
    {"role": "QA Representative", "kinds": ["sop"]}]}}


def test_author_may_also_approve(make_demo):
    demo = make_demo(registry=registry_with(ALICE_ALSO_APPROVES))
    demo.sign(SOP_002, "p-alice", "Author")
    demo.sign(SOP_002, "p-alice", "Approver")
    demo.sign(SOP_002, "p-carol", "QA Representative")
    assert demo.document(SOP_002).complete


def test_author_may_not_be_qa(make_demo):
    demo = make_demo(registry=registry_with(ALICE_ALSO_APPROVES))
    demo.sign(SOP_002, "p-alice", "Author")
    demo.sign(SOP_002, "p-bob", "Approver")
    demo.sign(SOP_002, "p-alice", "QA Representative")
    doc = demo.document(SOP_002)
    assert not doc.complete
    assert "separation of duties" in doc.excluded[0]["reason"]


def test_one_row_per_person(make_demo):
    demo = make_demo(registry=registry_with(ALICE_ALSO_APPROVES),
                     policy={**POLICY, "one_row_per_person": True})
    demo.sign(SOP_002, "p-alice", "Author")
    demo.sign(SOP_002, "p-alice", "Approver")
    demo.sign(SOP_002, "p-carol", "QA Representative")
    doc = demo.document(SOP_002)
    assert not doc.complete
    assert "one row per person" in doc.excluded[0]["reason"]


def test_placeholder_revision_may_not_be_signed(demo):
    text = to_list_header((FIXTURES / "obs-qms" / SOP_002).read_text())
    demo.commit({SOP_002: text}, "Back to placeholders")
    sign_all(demo)
    doc = demo.document(SOP_002)
    assert not doc.complete
    assert_error(doc, "Revision is not filled in")


def test_embedded_image_changed_after_signing(make_demo):
    demo = make_demo(docs=(QM_001,))
    sign_all(demo, QM_001)
    assert demo.document(QM_001).complete
    demo.commit({"media/qm-fig1.png": b"\x89PNG changed"}, "New figure")
    doc = demo.document(QM_001)
    assert not doc.complete
    assert_error(doc, "Asset lines differ")


def test_two_files_with_one_document_id(demo):
    text = (demo.path / SOP_002).read_text()
    demo.commit({"SOP-002--Copy.md": text}, "Copy")
    result = demo.verify()
    assert any("has the same ID" in e for d in result.documents
               for e in d.errors)


def test_a_document_id_cannot_act_as_a_wildcard(demo):
    sign_all(demo)
    # The same content under another file name, claiming ID "SOP-00*".
    text = (demo.path / SOP_002).read_text().replace(
        "- Document ID: SOP-002", "- Document ID: SOP-00*", 1)
    demo.commit({"SOP-003--Wildcard.md": text}, "Wildcard ID")
    doc = demo.document("SOP-003--Wildcard.md")
    assert doc.signatures == [] and not doc.complete
    assert any("not allowed" in e for e in doc.errors)


def test_configuration_file_signed_by_qa(demo):
    demo.sign(".qms/signers.yaml", "p-carol", "QA Representative")
    demo.sign(".qms/policy.yaml", "p-bob", "Approver")
    signers = demo.document(".qms/signers.yaml")
    assert signers.complete and signers.canonical_form == "whole-file"
    policy = demo.document(".qms/policy.yaml")
    assert not policy.complete
    assert_error(policy, "does not hold Approver for documents of kind "
                         "qms-config")
    # Configuration signatures do not decide the result until M2.
    assert demo.verify().ok is False  # SOP-002 itself is unsigned


@pytest.mark.parametrize("bad", ["sub/SOP-002--Nested.md"])
def test_files_outside_the_kinds_are_ignored(demo, bad):
    text = (demo.path / SOP_002).read_text()
    demo.commit({bad: text}, "Nested copy")
    assert [d.path for d in demo.verify().documents] == [SOP_002]
