"""Characters a reader cannot see, or that change how text is displayed
(design plan, Step 3: "what you see is what you sign").

Bidirectional embedding, override and isolate controls can make text display
in a different order from the order it is stored in ("Trojan Source"), so a
signer could read one thing and sign another.  A document containing any of
them may not be signed.  Other invisible characters, such as zero-width
spaces and other format or control characters, are shown as warnings: they
are usually harmless leftovers from copying and pasting.
"""

import unicodedata
from dataclasses import dataclass

# LRE, RLE, PDF, LRO, RLO and LRI, RLI, FSI, PDI.
BIDI_CONTROLS = frozenset([*range(0x202A, 0x202F), *range(0x2066, 0x206A)])

# Unicode categories shown as warnings: control, format, private use,
# unassigned, and line and paragraph separators.
_FLAGGED = {"Cc", "Cf", "Co", "Cn", "Zl", "Zp"}


@dataclass(frozen=True)
class Finding:
    line: int  # 1-based
    column: int  # 1-based, in characters
    char: str

    @property
    def codepoint(self):
        return f"U+{ord(self.char):04X}"

    @property
    def name(self):
        return unicodedata.name(self.char, "unnamed character")

    @property
    def bidi(self):
        return ord(self.char) in BIDI_CONTROLS


def flagged(ch, following=""):
    """True if this character is invisible or changes how text displays.
    Tab and line feed are ordinary; so is a carriage return before a line
    feed."""
    if ch in "\t\n" or (ch == "\r" and following == "\n"):
        return False
    return unicodedata.category(ch) in _FLAGGED


def scan(text):
    """Every flagged character in `text`, with its position."""
    findings = []
    line, column = 1, 0
    for i, ch in enumerate(text):
        column += 1
        if flagged(ch, text[i + 1:i + 2]):
            findings.append(Finding(line, column, ch))
        if ch == "\n":
            line, column = line + 1, 0
    return findings


def scan_bytes(data):
    return scan(data.decode("utf-8", errors="replace"))


def describe(findings, limit=3):
    """A short description, for example
    'U+202E RIGHT-TO-LEFT OVERRIDE on line 12'."""
    parts = [f"{f.codepoint} {f.name} on line {f.line}"
             for f in findings[:limit]]
    more = len(findings) - limit
    if more > 0:
        parts.append(f"{more} more")
    return "; ".join(parts)
