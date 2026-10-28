from datetime import datetime, timezone

from qms_signer.core import tablefill
from qms_signer.core.docparse import parse_document
from qms_signer.core.tablefill import Expected
from tests.support.demo import HEADERS, fill_document_control, to_list_header

SOP_002 = "SOP-002--Document_and_Records_Controls_Procedure.md"
T = datetime(2026, 10, 28, 14, 1, 7, 512000, tzinfo=timezone.utc)
BLANK = Expected("", "")


def doc(text=None):
    text = text or fill_document_control(
        to_list_header((HEADERS / SOP_002).read_text()))
    return parse_document(SOP_002, text.encode())


EXPECTED = [
    Expected("Alice Smith", tablefill.signature_text("Authorship", T)),
    Expected("Bob Jones", tablefill.signature_text("Approval", T)),
    BLANK,
]


def test_signature_text():
    assert tablefill.signature_text("QA Approval", T) == (
        "Signed electronically (QA Approval), 2026-10-28 14:01:07 UTC")


def test_generated_text_round_trips_through_the_check():
    blank = doc()
    filled_bytes = tablefill.fill(blank, EXPECTED)
    filled = parse_document(SOP_002, filled_bytes)
    assert tablefill.check_table(filled, EXPECTED) == []
    assert filled.canonical == blank.canonical  # signatures still count
    assert ("| Author | Alice Smith | Signed electronically (Authorship), "
            "2026-10-28 14:01:07 UTC |\n") in filled_bytes.decode()
    assert "| QA Representative |  |  |\n" in filled_bytes.decode()
    # Filling twice changes nothing; clearing gives the canonical form.
    assert tablefill.fill(filled, EXPECTED) == filled_bytes
    assert tablefill.clear(filled) == blank.canonical


def mismatches(old, new):
    filled = tablefill.fill(doc(), EXPECTED).decode()
    assert old in filled
    return tablefill.check_table(doc(filled.replace(old, new)), EXPECTED)


def test_a_name_typed_by_hand():
    (e,) = mismatches("| QA Representative |  |  |",
                      "| QA Representative | Carol Diaz | Signed |")
    assert "no valid signature fills it" in e


def test_a_wrong_name_or_free_text_in_the_date_cell():
    (e,) = mismatches("| Approver | Bob Jones |", "| Approver | Dave Lee |")
    assert "the signatures give 'Bob Jones'" in e
    (e,) = mismatches("Signed electronically (Approval), 2026-10-28 14:01:07 "
                      "UTC", "approved by phone")
    assert "approved by phone" in e


def test_a_blank_row_that_is_signed():
    (e,) = mismatches("| Author | Alice Smith | Signed electronically "
                      "(Authorship), 2026-10-28 14:01:07 UTC |",
                      "| Author |  |  |")
    assert "is blank, but is signed by Alice Smith" in e


def test_whitespace_inside_a_cell_does_not_matter():
    assert mismatches("| Approver | Bob Jones |",
                      "| Approver |   Bob Jones   |") == []
