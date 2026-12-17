"""The service's mirror: its own copy of each repository (design plan, *The
parts involved*).

The service works only from content it has fetched itself.  The controlled
branch and every pull request head are fetched with forced updates, since
they move.  Signature and timestamp tags are never overwritten or deleted
here: a tag that later changes or disappears in Forgejo is reported, and
the mirror keeps the original (Step 8, the check that tags still exist).

Git calls on one repository take a file lock, so the web app and the worker
never fetch or write at the same time.
"""

import base64
import contextlib
import fcntl
import time
from dataclasses import dataclass, field

from ..core.errors import ToolError
from ..core.gitio import Repo

# Signature and timestamp tags, login evidence, and the audit log's
# anchors: all kept by the mirror, checked for and pushed back if deleted.
SIGNATURE_PREFIXES = ("refs/tags/sig/", "refs/tags/ts/", "refs/tags/ev/",
                      "refs/tags/audit/")


# The confirmer's records of login-system keys (core/loginkeys.py).  The
# mirror fetches them, but only the confirmer may create them in Forgejo,
# so one that disappears there is reported, not pushed back.
LOGIN_KEY_PREFIX = "refs/tags/loginkey/"


@dataclass
class TagReport:
    fetched: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)  # in the mirror only
    changed: list[str] = field(default_factory=list)  # differs in Forgejo


class LockTimeout(ToolError):
    pass


class Mirror:
    def __init__(self, state_dir, repo_cfg, remote_url, user=None,
                 token=None):
        self.cfg = repo_cfg
        self.path = (state_dir / "mirror" / repo_cfg.owner
                     / f"{repo_cfg.name}.git")
        self.lock_path = (state_dir / "locks"
                          / f"{repo_cfg.owner}__{repo_cfg.name}.lock")
        self.remote_url = remote_url
        env = {}
        if token:
            # The bot's token travels in the environment, never on the
            # command line or in the mirror's configuration.
            basic = base64.b64encode(f"{user}:{token}".encode()).decode()
            env = {"GIT_CONFIG_COUNT": "1",
                   "GIT_CONFIG_KEY_0": "http.extraHeader",
                   "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}"}
        self.repo = Repo(self.path, extra_env=env)

    @property
    def branch_ref(self):
        return f"refs/heads/{self.cfg.branch}"

    @contextlib.contextmanager
    def lock(self, timeout=60):
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.lock_path, "w") as f:
            end = time.monotonic() + timeout
            while True:
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() > end:
                        raise LockTimeout(f"{self.cfg.full_name} is busy")
                    time.sleep(0.1)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def ensure(self):
        if not (self.path / "HEAD").exists():
            self.path.mkdir(parents=True, exist_ok=True)
            self.repo.run("init", "--quiet", "--bare")

    def _fetch(self, *refspecs):
        self.repo.run("fetch", "--quiet", "--no-tags", "--no-write-fetch-head",
                      self.remote_url, *refspecs)

    def fetch_branch(self):
        self.ensure()
        self._fetch(f"+{self.branch_ref}:{self.branch_ref}")

    def fetch_pulls(self):
        self.ensure()
        self._fetch("+refs/pull/*/head:refs/pull/*/head")

    def fetch_pull(self, number):
        self.ensure()
        ref = f"refs/pull/{int(number)}/head"
        self._fetch(f"+{ref}:{ref}")

    def pull_head(self, number):
        ref = self.repo.ref(f"refs/pull/{int(number)}/head")
        return ref.oid if ref else None

    def remote_tags(self, prefixes=SIGNATURE_PREFIXES):
        """Forgejo's signature and timestamp tags: name -> object ID."""
        out = self.repo.run("ls-remote", "--tags", self.remote_url)
        tags = {}
        for line in out.decode().splitlines():
            oid, name = line.split("\t", 1)
            if name.endswith("^{}"):
                continue
            if name.startswith(prefixes):
                tags[name] = oid
        return tags

    def local_tags(self, prefixes=SIGNATURE_PREFIXES):
        tags = {}
        for prefix in prefixes:
            for ref in self.repo.for_each_ref(prefix):
                tags[ref.name] = ref.oid
        return tags

    def sync_tags(self):
        """Fetches new signature tags; reports ones missing or changed in
        Forgejo.  Existing tags in the mirror are never replaced.  The
        confirmer's new `loginkey/` tags are fetched with them, since
        signatures are checked against them; `sync_login_keys` reports on
        those."""
        self.ensure()
        prefixes = SIGNATURE_PREFIXES + (LOGIN_KEY_PREFIX,)
        remote = self.remote_tags(prefixes)
        local = self.local_tags(prefixes)
        report = TagReport()
        new = [name for name in remote if name not in local]
        for i in range(0, len(new), 100):
            batch = new[i:i + 100]
            self._fetch(*(f"{name}:{name}" for name in batch))
            report.fetched += [n for n in batch
                               if not n.startswith(LOGIN_KEY_PREFIX)]
        ours = [n for n in local if not n.startswith(LOGIN_KEY_PREFIX)]
        report.missing = sorted(n for n in ours if n not in remote)
        report.changed = sorted(n for n in ours if remote.get(n, local[n])
                                != local[n])
        return report

    def sync_login_keys(self):
        """Fetches new `loginkey/` tags; reports ones missing or changed in
        Forgejo.  Existing ones in the mirror are never replaced."""
        self.ensure()
        prefixes = (LOGIN_KEY_PREFIX,)
        remote = self.remote_tags(prefixes)
        local = self.local_tags(prefixes)
        report = TagReport()
        new = [name for name in remote if name not in local]
        for i in range(0, len(new), 100):
            batch = new[i:i + 100]
            self._fetch(*(f"{name}:{name}" for name in batch))
            report.fetched += batch
        report.missing = sorted(n for n in local if n not in remote)
        report.changed = sorted(n for n in local
                                if n in remote and remote[n] != local[n])
        return report
