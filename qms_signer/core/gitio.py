"""Access to a git repository through the git binary.

Every call sets GIT_NO_REPLACE_OBJECTS, so replace refs cannot substitute one
object for another, and ignores the system and user git configuration, so
nothing outside the repository changes what the verifier sees.
"""

import os
import subprocess
from dataclasses import dataclass

from .errors import ToolError

GIT = os.environ.get("QMS_GIT", "git")


@dataclass(frozen=True)
class Ref:
    name: str  # full name, for example refs/tags/sig/SOP-002/...
    oid: str  # the object the ref points at
    type: str  # that object's type: commit, tag, blob or tree


@dataclass(frozen=True)
class TreeEntry:
    mode: str
    type: str
    oid: str
    path: str


class Repo:
    def __init__(self, path, extra_env=None):
        self.path = str(path)
        # For example GIT_CONFIG_COUNT and friends carrying the service's
        # credentials, so they never appear on a command line or in a file.
        self.extra_env = dict(extra_env or {})

    def _env(self):
        env = dict(os.environ)
        env.update(
            GIT_NO_REPLACE_OBJECTS="1",
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_TERMINAL_PROMPT="0",
            LC_ALL="C",
        )
        env.update(self.extra_env)
        return env

    def run(self, *args, input=None, check=True, env=None):
        """Runs git and returns its standard output as bytes.  `env` adds
        variables for this call only (for example GIT_INDEX_FILE)."""
        proc = subprocess.run(
            [GIT, "-C", self.path, *args],
            input=input,
            capture_output=True,
            env={**self._env(), **(env or {})},
        )
        if check and proc.returncode != 0:
            err = proc.stderr.decode(errors="replace").strip()
            raise ToolError(f"git {' '.join(args)}: {err}")
        return proc.stdout

    # --- reading ----------------------------------------------------------

    def rev_parse_commit(self, rev):
        out = self.run("rev-parse", "--verify", "--end-of-options",
                       f"{rev}^{{commit}}")
        return out.decode().strip()

    def object_type(self, oid):
        """Returns the object's type, or None if it does not exist."""
        out = self.run("cat-file", "-t", oid, check=False)
        return out.decode().strip() or None

    def cat_blob(self, oid):
        return self.run("cat-file", "blob", oid)

    def cat_tag(self, oid):
        return self.run("cat-file", "tag", oid)

    def ls_tree(self, commit):
        """Every file in the commit's tree, recursively."""
        out = self.run("ls-tree", "-r", "-z", "--full-tree", commit)
        entries = []
        for item in out.split(b"\0"):
            if not item:
                continue
            meta, path = item.split(b"\t", 1)
            mode, typ, oid = meta.decode().split()
            entries.append(TreeEntry(mode, typ, oid, path.decode()))
        return entries

    def for_each_ref(self, prefix):
        fmt = "%(refname)%00%(objectname)%00%(objecttype)"
        out = self.run("for-each-ref", f"--format={fmt}", prefix)
        refs = []
        for line in out.decode().splitlines():
            name, oid, typ = line.split("\0")
            refs.append(Ref(name, oid, typ))
        return refs

    def ref(self, name):
        """The named ref, or None if it does not exist."""
        found = [r for r in self.for_each_ref(name) if r.name == name]
        return found[0] if found else None

    def hash_blob(self, data):
        """The blob ID git would give these bytes, without storing them."""
        return self.run("hash-object", "-t", "blob", "--stdin",
                        input=data).decode().strip()

    def blob_at(self, commit, path):
        """The blob ID of `path` at `commit`, or None."""
        out = self.run("rev-parse", "--verify", "--quiet", f"{commit}:{path}",
                       check=False).decode().strip()
        return out or None

    def first_parent_commits(self, commit):
        out = self.run("rev-list", "--first-parent", commit)
        return out.decode().split()

    def first_parent_changes(self, since, until, prefix):
        """Changes under `prefix` in each first-parent commit after `since`
        up to `until`, oldest first, each compared with its first parent:
        a list of (commit, {path: new blob ID, or None if deleted})."""
        out = self.run("log", "--first-parent", "--diff-merges=first-parent",
                       "--reverse", "--format=%H", "--raw", "--no-renames",
                       "--no-abbrev", f"{since}..{until}", "--", prefix)
        changes = []
        for line in out.decode().splitlines():
            if not line:
                continue
            if not line.startswith(":"):
                changes.append((line.strip(), {}))
                continue
            meta, path = line.split("\t", 1)
            new = meta.split()[3]
            changes[-1][1][path] = None if set(new) == {"0"} else new
        return [c for c in changes if c[1]]

    def merge_base(self, a, b):
        """The best common ancestor of two commits, or None."""
        out = self.run("merge-base", a, b, check=False).decode().strip()
        return out or None

    def changed_paths(self, base, head):
        """Files that differ between two commits, renames shown as a
        deletion and an addition: a list of (status letter, path)."""
        out = self.run("diff", "--name-status", "--no-renames", "-z",
                       base, head)
        items = out.decode().split("\0")
        return [(items[i][0], items[i + 1])
                for i in range(0, len(items) - 1, 2)]

    def path_history(self, commit, path):
        """Blob IDs that `path` has had along the first-parent history."""
        out = self.run("rev-list", "--first-parent", commit, "--", path)
        blobs = []
        for c in out.decode().split():
            oid = self.run("rev-parse", "--verify", "--quiet", f"{c}:{path}",
                           check=False).decode().strip()
            if oid and oid not in blobs:
                blobs.append(oid)
        return blobs

    # --- writing (the service and the tests) ------------------------------

    def write_blob(self, data):
        return self.run("hash-object", "-t", "blob", "-w", "--stdin",
                        input=data).decode().strip()

    def mktag(self, data):
        """Stores a tag object after git's own format checks."""
        return self.run("mktag", input=data).decode().strip()

    def update_ref(self, name, oid):
        self.run("update-ref", name, oid, "0" * 40)
