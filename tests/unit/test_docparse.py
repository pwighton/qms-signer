import pytest

from qms_signer.core.docparse import (PLACEHOLDER, config_document,
                                      parse_document)
from qms_signer.core.errors import DocumentError
from tests.support.demo import HEADERS, fill_document_control, to_list_header

ALL = sorted(p.name for p in HEADERS.glob("*.md"))
SOP_002 = "SOP-002--Document_and_Records_Controls_Procedure.md"


def text(name=SOP_002, filled=True):
    t = to_list_header((HEADERS / name).read_text())
    return fill_document_control(t) if filled else t


def parse(t, path=SOP_002):
    return parse_document(path, t.encode())


def test_all_seventeen_headers_parse():
    assert len(ALL) == 17
    for name in ALL:
        converted = text(name, filled=False)
        doc = parse_document(name, converted.encode())
        assert name.startswith(doc.doc_id + "--")
        assert [r.role for r in doc.rows] == ["Author", "Approver",
                                              "QA Representative"]
        assert all(r.blank for r in doc.rows)
        assert doc.revision == doc.effective_date == PLACEHOLDER
        assert doc.unsignable_reasons() == ["Revision is not filled in",
                                            "Effective date is not filled in"]
        # Blank tables are already in canonical form.
        assert doc.canonical == converted.encode()


def test_the_old_document_control_table_is_refused():
    raw = (HEADERS / SOP_002).read_text()  # obs-qms at 3783d21
    with pytest.raises(DocumentError, match="Document Control must be the "
                                            "list"):
        parse(raw)


CONTROL = ("- Document ID: SOP-002\n"
           "- Title: Document and Records Controls Procedure\n"
           "- Revision: 1\n"
           "- Effective date: 2026-11-02\n")


@pytest.mark.parametrize("block, error", [
    (CONTROL.replace("- Title: Document and Records Controls Procedure\n",
                     ""), "found 3 list items"),
    (CONTROL + "- Owner: QA\n", "found 5 list items"),
    ("- Title: Document and Records Controls Procedure\n"
     "- Document ID: SOP-002\n- Revision: 1\n- Effective date: 2026-11-02\n",
     "expected '- Document ID: <value>'"),
    (CONTROL.replace("- Title: Document and Records Controls Procedure",
                     "- Title:   "), "expected '- Title: <value>'"),
    (CONTROL.replace("- Title:", "* Title:"), "found 1 list items"),
    (CONTROL.replace("- Revision:", "- Rev:"), "expected '- Revision: "),
])
def test_document_control_list_rules(block, error):
    with pytest.raises(DocumentError, match=error):
        parse(text().replace(CONTROL, block))


def test_any_title_fits():
    title = "Validation: Data | Integrity, Management (and more)"
    doc = parse(text().replace(
        "- Title: Document and Records Controls Procedure",
        f"- Title: {title}"))
    assert doc.title == title


def test_front_matter_is_not_read():
    t = text().replace('subtitle: "SOP-002: Document and Records Controls '
                       'Procedure"', 'subtitle: "Something else"')
    assert parse(t).title == "Document and Records Controls Procedure"


def test_titles():
    sop = parse(text())
    assert sop.title == "Document and Records Controls Procedure"
    qm = parse_document("QM-001--QualityManual.md",
                        text("QM-001--QualityManual.md").encode())
    assert qm.title == "__NewInstitute__ Quality Manual"
    assert qm.assets == ["media/qm-fig1.png"]


def test_filled_document_control_is_signable():
    doc = parse(text())
    assert (doc.revision, doc.effective_date) == ("1", "2026-11-02")
    assert doc.unsignable_reasons() == []


FILLED = ("| Author | Alice Smith | Signed electronically (Authorship), "
          "2026-10-28 14:01:07 UTC |")


def test_filled_table_has_the_same_canonical_form():
    blank = parse(text())
    filled = parse(text().replace("| Author |  |  |", FILLED))
    assert filled.rows[0].name == "Alice Smith"
    assert filled.canonical == blank.canonical
    assert filled.canonical_sha256 == blank.canonical_sha256


def test_any_other_change_changes_the_canonical_form():
    blank = parse(text())
    for old, new in (("| Author |  |  |", "| Author  |  |  |"),
                     ("| Author |  |  |", "| Author |  |  | "),
                     ("establishes the systematic", "establishes a systematic"),
                     ("**Approvals**", "**Approvals** ")):
        changed = text().replace(old, new, 1)
        assert changed != text()
        try:
            doc = parse(changed)
        except DocumentError:
            continue
        assert doc.canonical != blank.canonical, (old, new)


@pytest.mark.parametrize("old, new, error", [
    ("| Author |  |  |", "| Author | A | B | C |", "three cells"),
    ("| Author |  |  |", "| Author | Alice \\| Smith |  |", "three cells"),
    ("| Author |  |  |", "|  |  |  |", "no role"),
    ("**Approvals**", "**Approval**", "found 0"),
    ("| Role | Name | Signature / Date |", "| Role | Name | Date |",
     "wrong header"),
])
def test_rejects(old, new, error):
    with pytest.raises(DocumentError, match=error):
        parse(text().replace(old, new, 1))


def test_rejects_a_second_approvals_table():
    t = text()
    block = t[t.index("**Approvals**"):t.index("## 1.0")]
    with pytest.raises(DocumentError, match="found 2"):
        parse(t.replace(block, block + block, 1))


def test_extra_approver_rows():
    t = text().replace("| Approver |  |  |\n",
                       "| Approver |  |  |\n| Approver |  |  |\n")
    assert [r.role for r in parse(t).rows] == ["Author", "Approver",
                                               "Approver", "QA Representative"]


def test_links_are_not_assets_and_images_outside_are_refused():
    t = text() + "\nSee [SOP-004](SOP-004--Computer.md) and ![x](img/a.png).\n"
    assert parse(t).assets == ["img/a.png"]
    with pytest.raises(DocumentError, match="outside"):
        parse(text() + "\n![x](../secret.png)\n")
    remote = text() + "\n![x](https://example.com/a.png)\n"
    assert parse(remote).assets == []


def test_config_documents_are_whole_files():
    doc = config_document(".qms/signers.yaml", b"version: 1\n")
    assert (doc.doc_id, doc.title, doc.canonical_form) == (
        "QMS-SIGNERS", "Signer registry", "whole-file")
    assert doc.canonical == b"version: 1\n"
    assert doc.unsignable_reasons() == []
