"""The obs-qms snapshot the demo uses, prepared for signing.

obs-qms at the pinned commit still has a Document Control table, with the
title in the front matter's subtitle.  The demo converts each header to the
Document Control list and fills in revision 1 and a planned effective date;
`__NewInstitute__` stays as it is.
"""

import re
import subprocess
import tempfile
from pathlib import Path

import yaml

COMMIT = "3783d212d6c6cdd8c691e50decc42eec373b946e"
CONTROLLED = re.compile(r"(QM|SOP)-\d{3}--.*\.md")

_OLD_CONTROL = re.compile(
    r"\*\*Document Control\*\*\n\n"
    r"\| Document ID \| Revision \| Effective date \|\n"
    r"\|[-|]+\|\n"
    r"\| (\S+) \| (.+?) \| (.+?) \|\n")


def to_list_header(text):
    """Converts an obs-qms header (commit 3783d21) to the Document Control
    list.  The title comes from the front matter's subtitle `<ID>: <title>`,
    or from `title:` for QM-001."""
    front = yaml.safe_load(text.split("---\n")[1])
    m = _OLD_CONTROL.search(text)
    doc_id, revision, effective = m.groups()
    subtitle = str(front.get("subtitle", ""))
    title = (subtitle.split(": ", 1)[1] if subtitle.startswith(doc_id + ": ")
             else front["title"])
    block = (f"**Document Control**\n\n- Document ID: {doc_id}\n"
             f"- Title: {title}\n- Revision: {revision}\n"
             f"- Effective date: {effective}\n")
    return text[:m.start()] + block + text[m.end():]


def fill_document_control(text, revision="1", effective="2026-11-02"):
    """Replaces the 'assigned on release' placeholders in Document Control."""
    for key, value in (("Revision", revision), ("Effective date", effective)):
        text = re.sub(rf"^- {key}: _\(assigned on release\)_$",
                      f"- {key}: {value}", text, count=1, flags=re.M)
    return text


def release_files(bundle, effective):
    """The controlled documents and their media from the snapshot, ready for
    the first-release pull request: path -> bytes."""
    with tempfile.TemporaryDirectory(prefix="obs-qms-") as d:
        # The bundle has no HEAD: name the branch so git need not guess.
        subprocess.run(["git", "-c", "init.defaultBranch=main", "clone", "-q",
                        "--branch", "main", str(bundle), d], check=True)
        subprocess.run(["git", "-C", d, "checkout", "-q", COMMIT], check=True)
        root = Path(d)
        files = {}
        for path in sorted(root.iterdir()):
            if CONTROLLED.fullmatch(path.name):
                text = fill_document_control(
                    to_list_header(path.read_text()), "1", effective)
                files[path.name] = text.encode()
        for path in sorted((root / "media").iterdir()):
            files[f"media/{path.name}"] = path.read_bytes()
        return files
