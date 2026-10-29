from qms_signer.core import textcheck
from qms_signer.core.docparse import parse_document

from tests.support.demo import SOP_002, controlled_text


def test_ordinary_text_has_no_findings():
    text = "Line one\tтекст § – “quoted” 😀\r\nLine two\n"
    assert textcheck.scan(text) == []


def test_findings_have_positions_and_names():
    found = textcheck.scan("ab​c\nx‮y\n")
    assert [(f.line, f.column, f.codepoint, f.bidi) for f in found] == [
        (1, 3, "U+200B", False), (2, 2, "U+202E", True)]
    assert found[1].name == "RIGHT-TO-LEFT OVERRIDE"


def test_every_bidi_embedding_override_and_isolate_control_is_bidi():
    for cp in [*range(0x202A, 0x202F), *range(0x2066, 0x206A)]:
        [f] = textcheck.scan(f"a{chr(cp)}b")
        assert f.bidi, hex(cp)
    # Marks are invisible but do not reorder text on their own.
    [lrm] = textcheck.scan("a‎b")
    assert not lrm.bidi


def test_other_invisible_characters_are_flagged():
    for ch in "­⁠﻿\u0000\u001b \r":
        assert textcheck.scan(f"a{ch}b"), repr(ch)


def test_describe_limits_the_list():
    found = textcheck.scan("​\n" * 5)
    assert textcheck.describe(found) == (
        "U+200B ZERO WIDTH SPACE on line 1; U+200B ZERO WIDTH SPACE on line "
        "2; U+200B ZERO WIDTH SPACE on line 3; 2 more")


def test_a_document_with_bidi_controls_cannot_be_signed():
    text = controlled_text(SOP_002).replace("PURPOSE", "PUR⁧POSE", 1)
    doc = parse_document(SOP_002, text.encode())
    [reason] = doc.unsignable_reasons()
    assert reason.startswith("it contains characters that change the "
                             "direction of text (U+2067 RIGHT-TO-LEFT "
                             "ISOLATE on line ")


def test_zero_width_characters_do_not_block_signing():
    text = controlled_text(SOP_002).replace("PURPOSE", "PUR​POSE", 1)
    assert parse_document(SOP_002, text.encode()).unsignable_reasons() == []
