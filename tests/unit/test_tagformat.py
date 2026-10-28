import dataclasses
from datetime import datetime, timezone

import pytest

from qms_signer.core.errors import FormatError
from qms_signer.core.tagformat import (
    Asset, SignatureRecord, SigTagName, build_tag_payload, format_message,
    format_token_message, parse_message, parse_sig_tag_name, parse_tag_object,
    parse_token_message)

T = datetime(2026, 10, 28, 14, 3, 15, tzinfo=timezone.utc)
BLOB = "a" * 40


def record(**changes):
    rec = SignatureRecord(
        document="SOP-002", title="Document and Records Controls Procedure",
        revision="4",
        path="SOP-002--Document_and_Records_Controls_Procedure.md",
        canonical_form="approvals-v1", blob=BLOB, content_sha256="b" * 64,
        assets=[Asset("media/fig.png", "c" * 40, "d" * 64)],
        role="Approver", meaning="Approval",
        statement="I approve this document for use.",
        signer_name="Bob Jones", signer_email="bob@example.edu",
        signer_id="p-bob", forge_username="bob", forge_user_id=9,
        signed_at=T, pull_request="https://forge.example.edu/qms/pulls/42",
        head_commit="e" * 40, base_commit="f" * 40, registry_blob="1" * 40,
        policy_blob="2" * 40, auth_method="oidc",
        auth_subject="iss=https://login.example.edu; sub=f3c2",
        auth_time=T, auth_evidence="sha256:" + "3" * 64, intent_id="6f0d1a2b",
        batch_index=2, batch_size=3, service_version="0.1.0",
        service_key="SHA256:" + "A" * 43)
    return dataclasses.replace(rec, **changes)


def test_round_trip():
    rec = record()
    text = format_message(rec)
    assert text.startswith("Signature-Version: 1\nDocument: SOP-002\n")
    assert "Asset: media/fig.png " + "c" * 40 + " sha256:" + "d" * 64 in text
    assert parse_message(text) == rec


def test_forgejo_password_records_whether_a_code_was_entered():
    for otp in ("yes", "no"):
        rec = record(auth_method="forgejo", auth_subject="user_id=9",
                     auth_evidence=f"none; otp_supplied={otp}")
        assert parse_message(format_message(rec)) == rec


@pytest.mark.parametrize("method, evidence", [
    ("forgejo", "sha256:" + "3" * 64),  # no reply to fingerprint
    ("forgejo", "none"),  # must say whether a code was entered
    ("forgejo", "none; otp_supplied=maybe"),
    ("oidc", "none; otp_supplied=yes"),  # OIDC always has a reply
    ("saml", "none"),
])
def test_evidence_must_suit_the_method(method, evidence):
    with pytest.raises(FormatError, match="Auth-Evidence"):
        format_message(record(auth_method=method, auth_evidence=evidence))


def test_whole_file_round_trip():
    rec = record(document="QMS-SIGNERS", title="Signer registry",
                 revision=None, path=".qms/signers.yaml",
                 canonical_form="whole-file", assets=[],
                 role="QA Representative")
    assert parse_message(format_message(rec)) == rec


def lines():
    return format_message(record()).splitlines(keepends=True)


@pytest.mark.parametrize("mutate, error", [
    (lambda ls: ls[:1] + ["Evil: x\n"] + ls[1:], "unknown key"),
    (lambda ls: ls + [ls[-1]], "repeated"),
    (lambda ls: [ls[1], ls[0]] + ls[2:], "out of order"),
    (lambda ls: [x for x in ls if not x.startswith("Role:")], "missing"),
    (lambda ls: [x for x in ls if not x.startswith("Revision:")],
     "Revision is required"),
    (lambda ls: [x.replace("Title: Document", "Title: -----BEGIN")
                 for x in ls], "-----BEGIN"),
    (lambda ls: [x.replace("Bob Jones", "Bob\0Jones") for x in ls],
     r"U\+0000"),
    (lambda ls: [x.replace("Bob Jones", "Bob ‮Jones") for x in ls],
     r"U\+202E"),
    (lambda ls: [x.replace("Title: Document", "Title:  Document")
                 for x in ls], "spaces"),
    (lambda ls: [x.replace("2026-10-28T14:03:15Z", "2026-10-28 14:03")
                 for x in ls], "YYYY-MM-DD"),
    (lambda ls: [x.replace("batch=2/3", "batch=4/3") for x in ls],
     "impossible"),
    (lambda ls: [x.replace("Signature-Version: 1", "Signature-Version: 2")
                 for x in ls], "unsupported"),
])
def test_rejects(mutate, error):
    with pytest.raises(FormatError, match=error):
        parse_message("".join(mutate(lines())))


def test_rejects_a_line_break_inside_a_value():
    # A value with a newline would read as a second line with no key.
    text = "".join(lines()).replace("Title: Document",
                                    "Title: Document\nand more")
    with pytest.raises(FormatError):
        parse_message(text)


def test_format_refuses_what_parse_rejects():
    with pytest.raises(FormatError):
        format_message(record(title="Line one\nRole: QA Representative"))


def test_whole_file_may_not_carry_revision_or_assets():
    rec = record(canonical_form="whole-file")
    with pytest.raises(FormatError, match="whole-file"):
        format_message(rec)


def test_assets_must_be_sorted_and_unique():
    a, b = Asset("a.png", "c" * 40, "d" * 64), Asset("b.png", "c" * 40,
                                                     "d" * 64)
    with pytest.raises(FormatError, match="sorted"):
        format_message(record(assets=[b, a]))
    with pytest.raises(FormatError, match="sorted"):
        format_message(record(assets=[a, a]))


def test_paths_must_be_normalised():
    with pytest.raises(FormatError):
        format_message(record(path="../SOP-002.md"))
    with pytest.raises(FormatError):
        format_message(record(path="/etc/passwd"))


def test_tag_names():
    name = SigTagName("SOP-002", BLOB, "approver", "p-bob")
    assert name.sig == f"sig/SOP-002/{BLOB}/approver/p-bob"
    assert name.ts == f"ts/SOP-002/{BLOB}/approver/p-bob"
    assert parse_sig_tag_name("refs/tags/" + name.sig) == name
    for bad in (f"ts/SOP-002/{BLOB}/approver/p-bob",
                f"sig/SOP-002/{BLOB[:39]}/approver/p-bob",
                f"sig/SOP-002/{BLOB}/Approver/p-bob",
                f"sig/SOP-002/{BLOB}/approver/p-bob/extra",
                f"sig/../{BLOB}/approver/p-bob"):
        with pytest.raises(FormatError):
            parse_sig_tag_name(bad)


def test_tag_object_split():
    payload = build_tag_payload(BLOB, "blob", "sig/x", "svc <s@x>", T,
                                "Signature-Version: 1\n")
    sig = (b"-----BEGIN SSH SIGNATURE-----\nAAAA\n"
           b"-----END SSH SIGNATURE-----\n")
    tag = parse_tag_object(payload + sig)
    assert (tag.object, tag.type, tag.tag) == (BLOB, "blob", "sig/x")
    assert tag.payload == payload
    assert tag.signature == sig
    assert tag.message == b"Signature-Version: 1\n"


def test_tag_object_rejects_extra_headers_and_bad_armor():
    payload = build_tag_payload(BLOB, "blob", "sig/x", "svc <s@x>", T, "m\n")
    with pytest.raises(FormatError, match="headers"):
        parse_tag_object(payload.replace(b"\n\n", b"\nencoding latin1\n\n", 1))
    with pytest.raises(FormatError, match="terminated"):
        parse_tag_object(payload + b"-----BEGIN SSH SIGNATURE-----\nAAAA\n")


def test_token_message():
    token = bytes(range(256))
    assert parse_token_message(format_token_message(token)) == token
    for bad in ("RFC3161-Token: !!!\n", "Token: AAAA\n",
                "RFC3161-Token: AAAA\nExtra\n"):
        with pytest.raises(FormatError):
            parse_token_message(bad)
