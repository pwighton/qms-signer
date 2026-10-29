"""Controlled documents: header fields, the Approvals table, the canonical
form, and the files a document embeds.

The header is a Document Control list (ID, title, revision, effective date)
and an Approvals table, both before the first `## ` heading.  Front matter
is not read.  The canonical form `approvals-v1` is the
file with the Name and Signature/Date cells of each Approvals row blanked to
two spaces; nothing else changes, byte for byte.  Files in `.qms/` are
signed whole (`whole-file`).
"""

import hashlib
import posixpath
import re
from dataclasses import dataclass, field

from . import textcheck
from .errors import DocumentError
from .tagformat import APPROVALS_V1, WHOLE_FILE

PLACEHOLDER = "_(assigned on release)_"
APPROVALS_MARK = "**Approvals**"
APPROVALS_HEADER = ["Role", "Name", "Signature / Date"]
CONTROL_MARK = "**Document Control**"
CONTROL_ITEMS = ("Document ID", "Title", "Revision", "Effective date")

# The four configuration files: fixed IDs and titles, kind qms-config.
CONFIG_KIND = "qms-config"
CONFIG_FILES = {
    ".qms/policy.yaml": ("QMS-POLICY", "Signing policy"),
    ".qms/signers.yaml": ("QMS-SIGNERS", "Signer registry"),
    ".qms/allowed_signers": ("QMS-ALLOWED-SIGNERS", "Service signing keys"),
    ".qms/tsa-roots.pem": ("QMS-TSA-ROOTS", "Timestamping authority roots"),
}
CONFIG_IDS = {doc_id for doc_id, _ in CONFIG_FILES.values()}

# Embedded images only.  Links to other files (for example to other SOPs)
# are references, not part of the document, and must not tie this
# document's signatures to their content.
_MD_IMAGE = re.compile(r"!\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
_HTML_IMAGE = re.compile(r"<img\b[^>]*\bsrc\s*=\s*[\"']([^\"']+)[\"']", re.I)
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
_SEPARATOR_CELL = re.compile(r":?-+:?")


@dataclass(frozen=True)
class ApprovalRow:
    line: int  # 1-based line number in the file
    role: str
    name: str
    signature: str
    prefix: str = ""  # the row up to and including the pipe after the role
    suffix: str = ""  # anything after the last pipe, with the line ending

    @property
    def blank(self):
        return not self.name and not self.signature

    def text(self, name="", signature=""):
        """The row with these cells; blank cells are two spaces."""
        if not name and not signature:
            return self.prefix + "  |  |" + self.suffix
        return f"{self.prefix} {name} | {signature} |{self.suffix}"


@dataclass
class Document:
    path: str
    canonical_form: str
    doc_id: str
    title: str
    canonical: bytes
    revision: str | None = None
    effective_date: str | None = None
    rows: list[ApprovalRow] = field(default_factory=list)
    assets: list[str] = field(default_factory=list)

    @property
    def canonical_sha256(self):
        return hashlib.sha256(self.canonical).hexdigest()

    def unsignable_reasons(self):
        """Why this version may not be signed (empty if it may be)."""
        reasons = []
        if self.canonical_form == APPROVALS_V1:
            for what, value in (("Revision", self.revision),
                                ("Effective date", self.effective_date)):
                if not value or value == PLACEHOLDER:
                    reasons.append(f"{what} is not filled in")
        bidi = [f for f in textcheck.scan_bytes(self.canonical) if f.bidi]
        if bidi:
            reasons.append("it contains characters that change the "
                           f"direction of text ({textcheck.describe(bidi)})")
        return reasons


def _cells(line, lineno):
    """Splits a table row; cells may not contain '|'."""
    text = line.rstrip("\r\n").rstrip()
    if not (text.startswith("|") and text.endswith("|")):
        raise DocumentError(f"line {lineno}: not a table row")
    return [c.strip() for c in text[1:-1].split("|")]


def _table_after(lines, mark_index, end):
    """Index range of the table that follows the marker line."""
    i = mark_index + 1
    while i < end and not lines[i].strip():
        i += 1
    start = i
    while i < end and lines[i].startswith("|"):
        i += 1
    if i - start < 2:
        mark = lines[mark_index].strip()
        raise DocumentError(f"line {mark_index + 1}: no table after {mark}")
    return start, i


def _control_list(lines, mark_index, end):
    """The four Document Control items, in order, as their values."""
    expected = ", ".join(f"'- {k}: '" for k in CONTROL_ITEMS)
    i = mark_index + 1
    while i < end and not lines[i].strip():
        i += 1
    items = []
    while i < end and lines[i].startswith("- "):
        items.append((i, lines[i].rstrip("\r\n")))
        i += 1
    if len(items) != len(CONTROL_ITEMS):
        raise DocumentError(
            f"line {mark_index + 1}: Document Control must be the list "
            f"{expected}, found {len(items)} list items")
    values = []
    for (i, line), key in zip(items, CONTROL_ITEMS):
        prefix = f"- {key}: "
        value = line[len(prefix):].strip() if line.startswith(prefix) else ""
        if not value:
            raise DocumentError(
                f"line {i + 1}: expected '{prefix}<value>', found {line!r}")
        values.append(value)
    return values


def _assets(path, text):
    base = posixpath.dirname(path)
    found = set()
    for regex in (_MD_IMAGE, _HTML_IMAGE):
        for m in regex.finditer(text):
            ref = m[1].split("#", 1)[0].split("?", 1)[0]
            if not ref or _SCHEME.match(ref) or ref.startswith("//"):
                continue
            if ref.startswith("/"):
                raise DocumentError(f"absolute image path {ref!r}")
            target = posixpath.normpath(posixpath.join(base, ref))
            if target.startswith("../") or target == "..":
                raise DocumentError(f"image outside the repository: {ref!r}")
            found.add(target)
    return sorted(found)


def parse_document(path, content):
    """Parses a markdown controlled document and builds its canonical form."""
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        raise DocumentError(f"{path}: not UTF-8") from None
    lines = text.splitlines(keepends=True)
    try:
        return _parse(path, text, lines)
    except DocumentError as e:
        raise DocumentError(f"{path}: {e}") from None


def _parse(path, text, lines):
    end = next((i for i, line in enumerate(lines) if line.startswith("## ")),
               len(lines))

    controls = [i for i in range(end) if lines[i].strip() == CONTROL_MARK]
    if len(controls) != 1:
        raise DocumentError(
            f"expected one Document Control list, found {len(controls)}")
    doc_id, title, revision, effective = _control_list(lines, controls[0],
                                                       end)

    marks = [i for i in range(end) if lines[i].strip() == APPROVALS_MARK]
    if len(marks) != 1:
        raise DocumentError(
            f"expected one Approvals table, found {len(marks)}")
    start, stop = _table_after(lines, marks[0], end)
    if _cells(lines[start], start + 1) != APPROVALS_HEADER:
        raise DocumentError("Approvals table has the wrong header")
    if not all(_SEPARATOR_CELL.fullmatch(c)
               for c in _cells(lines[start + 1], start + 2)):
        raise DocumentError("Approvals table has no separator row")

    rows = []
    canonical_lines = list(lines)
    for i in range(start + 2, stop):
        raw = lines[i]
        body = raw.rstrip("\r\n")
        newline = raw[len(body):]
        pipes = [p for p, ch in enumerate(body) if ch == "|"]
        if len(pipes) != 4 or pipes[0] != 0 or body[pipes[3] + 1:].strip():
            raise DocumentError(
                f"line {i + 1}: an Approvals row must have three cells, "
                "and cells may not contain '|'")
        role = body[1:pipes[1]].strip()
        if not role:
            raise DocumentError(f"line {i + 1}: Approvals row has no role")
        row = ApprovalRow(i + 1, role, body[pipes[1] + 1:pipes[2]].strip(),
                          body[pipes[2] + 1:pipes[3]].strip(),
                          prefix=body[:pipes[1] + 1],
                          suffix=body[pipes[3] + 1:] + newline)
        rows.append(row)
        canonical_lines[i] = row.text()
    if not rows:
        raise DocumentError("Approvals table has no rows")

    return Document(
        path=path,
        canonical_form=APPROVALS_V1,
        doc_id=doc_id,
        title=title,
        canonical="".join(canonical_lines).encode("utf-8"),
        revision=revision,
        effective_date=effective,
        rows=rows,
        assets=_assets(path, text),
    )


def config_document(path, content):
    """A `.qms/` file, signed whole."""
    doc_id, title = CONFIG_FILES[path]
    return Document(path=path, canonical_form=WHOLE_FILE, doc_id=doc_id,
                    title=title, canonical=content)
