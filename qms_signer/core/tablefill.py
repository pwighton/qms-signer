"""The Approvals table: the text the signatures produce, the check that a
table shows exactly that, and filling or clearing it (design plan, *Table
content*).

Each row of the table is matched to the signature that fills it (rows of
one role in TSA-time order, as requirements.assign decides).  A filled row
shows the signer's legal name, from the registry named in the signature,
and `Signed electronically (<Meaning>), <TSA time> UTC`.  A row no valid
signature fills is blank.  Anything else is a mismatch: a name typed by
hand, a stale name from an earlier version, free text, or rows of one role
in the wrong order.
"""

from dataclasses import dataclass

BLANK = ("", "")


def signature_text(meaning, gen_time):
    return (f"Signed electronically ({meaning}), "
            f"{gen_time:%Y-%m-%d %H:%M:%S} UTC")


@dataclass(frozen=True)
class Expected:
    name: str
    signature: str

    @property
    def cells(self):
        return (self.name, self.signature)


def expected_rows(doc, rows, signatures):
    """What each Approvals row must show.

    `rows` comes from requirements.assign, table rows first, in table order;
    `signatures` maps tag names to verify.SignatureResult.
    """
    expected = []
    for table_row, row in zip(doc.rows, rows):
        assert table_row.role == row.role and row.source == "table"
        if row.filled_by is None:
            expected.append(Expected(*BLANK))
            continue
        sig = signatures[row.filled_by.tag]
        expected.append(Expected(sig.signer_name,
                                 signature_text(sig.meaning, sig.gen_time)))
    return expected


def check_table(doc, expected):
    """Mismatches between the table and what the signatures produce."""
    errors = []
    for n, (row, want) in enumerate(zip(doc.rows, expected), 1):
        have = (row.name, row.signature)
        if have == want.cells:
            continue
        where = f"Approvals row {n} ({row.role})"
        if want.cells == BLANK:
            errors.append(f"{where} shows '{row.name}' / '{row.signature}', "
                          "but no valid signature fills it")
        elif row.blank:
            errors.append(f"{where} is blank, but is signed by "
                          f"{want.name}")
        else:
            errors.append(f"{where} shows '{row.name}' / '{row.signature}'; "
                          f"the signatures give '{want.name}' / "
                          f"'{want.signature}'")
    return errors


def fill(doc, expected):
    """The document with every row showing what the signatures produce."""
    lines = doc.canonical.decode("utf-8").splitlines(keepends=True)
    for row, want in zip(doc.rows, expected):
        lines[row.line - 1] = row.text(want.name, want.signature)
    return "".join(lines).encode("utf-8")


def clear(doc):
    """The document with the Name and Signature/Date cells blank."""
    return doc.canonical
