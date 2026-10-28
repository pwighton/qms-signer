"""The Approvals table on main must show exactly what the signatures give."""

from tests.support.demo import SOP_002

SIGNERS = (("p-alice", "Author"), ("p-bob", "Approver"),
           ("p-carol", "QA Representative"))


def sign_all(demo, signers=SIGNERS):
    for pid, role in signers:
        demo.sign(SOP_002, pid, role)


def table_errors(demo):
    (doc,) = demo.verify().documents
    return doc.table_errors


def edit(demo, old, new, message):
    text = (demo.path / SOP_002).read_text()
    assert old in text
    demo.commit({SOP_002: text.replace(old, new, 1)}, message)


def test_a_filled_table_matches(demo):
    sign_all(demo)
    demo.fill(SOP_002)
    assert table_errors(demo) == []
    assert demo.verify().ok


def test_a_name_and_date_typed_by_hand(demo):
    demo.sign(SOP_002, "p-alice", "Author")
    demo.sign(SOP_002, "p-bob", "Approver")
    demo.fill(SOP_002)
    edit(demo, "| QA Representative |  |  |",
         "| QA Representative | Carol Diaz | Signed electronically (QA "
         "Approval), 2026-10-28 15:22:40 UTC |", "Typed by hand")
    (e,) = table_errors(demo)
    assert "QA Representative" in e and "no valid signature fills it" in e
    assert not demo.verify().ok


def test_free_text_in_a_date_cell(demo):
    sign_all(demo)
    demo.fill(SOP_002)
    text = (demo.path / SOP_002).read_text()
    line = next(x for x in text.splitlines() if x.startswith("| Approver |"))
    edit(demo, line, "| Approver | Bob Jones | approved by phone |",
         "Free text")
    (e,) = table_errors(demo)
    assert "approved by phone" in e


def test_stale_names_from_an_earlier_version(demo):
    sign_all(demo)
    demo.fill(SOP_002)
    # Revision 2: Dave approves instead of Bob; nobody refills the table.
    edit(demo, "systematic approach", "systematic, documented approach",
         "Revision 2")
    sign_all(demo, (("p-alice", "Author"), ("p-dave", "Approver"),
                    ("p-carol", "QA Representative")))
    errors = table_errors(demo)
    # The approver row still names Bob; other rows differ only if a new
    # TSA time falls in a different second from the old one.
    assert any("Approval" in e and "Bob Jones" in e and "Dave Lee" in e
               for e in errors)
    demo.fill(SOP_002)
    assert table_errors(demo) == []


def test_rows_of_one_role_out_of_order(demo):
    edit(demo, "| Approver |  |  |\n", "| Approver |  |  |\n" * 2,
         "Two approvers")
    sign_all(demo)
    demo.sign(SOP_002, "p-dave", "Approver")
    demo.fill(SOP_002)
    assert table_errors(demo) == []
    text = (demo.path / SOP_002).read_text()
    rows = [x for x in text.splitlines() if x.startswith("| Approver |")]
    assert "Bob Jones" in rows[0] and "Dave Lee" in rows[1]
    swapped = text.replace(rows[0], "SWAP").replace(rows[1], rows[0]).replace(
        "SWAP", rows[1])
    demo.commit({SOP_002: swapped}, "Swap the approver rows")
    assert len(table_errors(demo)) == 2


def test_a_partly_signed_document(demo):
    demo.sign(SOP_002, "p-alice", "Author")
    demo.fill(SOP_002)
    (doc,) = demo.verify().documents
    assert doc.table_errors == []  # the table shows exactly the one signature
    assert not doc.signed and not doc.complete
