"""The fill commit (design plan, Step 6): once every row of every controlled
document in a pull request is signed, the bot writes each signer's legal
name and signing time into the Approvals tables, in one commit on the pull
request's branch.

The commit changes only the Name and Signature/Date cells, so every
canonical form, and so every signature, is unchanged.  It is an ordinary
push, never forced: if the author pushes at the same moment, the bot's push
is refused and the next check tries again.  The same code corrects a table
that differs from what the signatures give on a fully signed pull request
(names typed by hand, or left from an earlier revision).
"""

import logging
import os
import re
import tempfile

from ..core import tablefill
from ..core.errors import ToolError
from ..core.tagformat import APPROVALS_V1

log = logging.getLogger(__name__)

_IDENT = re.compile(r"(.+) <([^<>]+)>")


def files_to_fill(state):
    """path -> filled bytes, for every document whose table differs from
    what its signatures give.  Only for a fully signed pull request."""
    if state.has_problems or not state.documents or (
            state.signed != state.total):
        return {}
    files = {}
    for ds in state.documents:
        doc = ds.document
        if doc is None or doc.canonical_form != APPROVALS_V1:
            continue
        if ds.result.table_errors:
            files[ds.path] = tablefill.fill(doc, ds.result.expected)
    return files


def fill(mirror, state, branch, ident):
    """Commits the filled tables on top of the pull request's head and pushes
    them to `branch`.  Returns the new commit, or None if there was nothing
    to fill or the push was refused."""
    files = files_to_fill(state)
    if not files:
        return None
    repo = mirror.repo
    m = _IDENT.fullmatch(ident)
    name, email = (m[1], m[2]) if m else ("qms-signer", "qms-signer@localhost")
    modes = {e.path: e.mode for e in repo.ls_tree(state.head)}
    with tempfile.TemporaryDirectory(prefix="qms-fill-") as d:
        env = {"GIT_INDEX_FILE": os.path.join(d, "index"),
               "GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email,
               "GIT_COMMITTER_NAME": name, "GIT_COMMITTER_EMAIL": email}
        repo.run("read-tree", state.head, env=env)
        for path, data in sorted(files.items()):
            blob = repo.write_blob(data)
            repo.run("update-index", "--cacheinfo",
                     f"{modes.get(path, '100644')},{blob},{path}", env=env)
        tree = repo.run("write-tree", env=env).decode().strip()
        listed = "\n".join(f"- {d.label}" for d in state.documents
                           if d.path in files)
        message = ("Fill in the Approvals tables\n\n"
                   "Written by qms-signer from the signatures; only the Name "
                   "and\nSignature/Date cells change.\n\n" + listed + "\n")
        commit = repo.run("commit-tree", tree, "-p", state.head,
                          input=message.encode(), env=env).decode().strip()
    try:
        repo.run("push", "--quiet", mirror.remote_url,
                 f"{commit}:refs/heads/{branch}")
    except ToolError as e:
        log.warning("%s#%s: the fill commit was not accepted (%s); trying "
                    "again at the next check", state.full_name, state.number,
                    str(e).splitlines()[-1])
        return None
    return commit
