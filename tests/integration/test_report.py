"""The signature report: every check shown, failures never left out."""

from datetime import timedelta

from qms_signer.core import report
from qms_signer.core.sshsig import allowed_signer_fingerprints
from tests.support.demo import SOP_002, now

SIGNERS = (("p-alice", "Author"), ("p-bob", "Approver"),
           ("p-carol", "QA Representative"))


def render(demo, **kw):
    result = demo.verify(history=True)
    keys = allowed_signer_fingerprints(
        (demo.path / ".qms/allowed_signers").read_bytes())
    return report.render(result, repo_path=str(demo.path), service_keys=keys,
                         **kw)


def test_valid_invalid_and_superseded_signatures(demo):
    for pid, role in SIGNERS:
        demo.sign(SOP_002, pid, role)  # revision as committed
    text = (demo.path / SOP_002).read_text()
    demo.commit({SOP_002: text.replace("systematic approach",
                                       "systematic, documented approach")},
                "Revision 2")
    demo.sign(SOP_002, "p-alice", "Author")
    demo.sign(SOP_002, "p-bob", "Approver", overrides={"meaning": "Review"})
    demo.sign(SOP_002, "p-carol", "QA Representative",
              overrides={"signed_at": now() - timedelta(hours=1)})
    out = render(demo)

    assert "| Result | **FAIL** (0 of 1 documents complete) |" in out
    # The two failures, each under the check it belongs to.
    assert "**FAIL**: role and meaning" in out
    assert "Meaning or Statement differ from the policy" in out
    assert "**FAIL**: clock skew" in out
    assert "limit 120 s" in out
    # Passing checks are listed too.
    assert out.count("pass: service signature") >= 3
    # The earlier version and its three signatures.
    assert "### Earlier versions" in out
    earlier = out.split("### Earlier versions")[1]
    assert earlier.count("- Result: valid") == 3
    # Footer.
    assert "Service keys in force: SHA256:" in out
    assert demo.head in out


def test_text_from_documents_cannot_change_the_layout(demo):
    text = (demo.path / SOP_002).read_text()
    demo.commit({SOP_002: text.replace(
        "- Title: Document and Records Controls Procedure",
        "- Title: <script>alert(1)</script> | *bold* __x__")}, "Odd title")
    out = render(demo)
    assert "<script>" not in out
    assert r"\<script\>alert(1)\</script\> \| \*bold\* \_\_x\_\_" in out


def test_one_document(demo):
    out = render(demo, doc_id="SOP-999")
    assert "No controlled document has ID SOP\\-999" not in out
    assert "No controlled document has ID SOP-999." in out
    assert "| Result | **FAIL** (0 of 0 documents complete) |" in out


def test_trust_chain_events_are_listed(demo):
    demo.commit({".qms/signers.yaml": "version: 1\npeople: []\n"},
                "Unsigned registry change")
    out = render(demo)
    assert "## Changes to the .qms/ files" in out
    assert "| **no** | not signed under the configuration in force |" in out
