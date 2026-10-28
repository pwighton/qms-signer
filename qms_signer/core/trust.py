"""Which versions of the four `.qms/` files to believe (design plan, *Trust
anchors*).

The chain starts at the genesis pins: a commit and the blob IDs of the four
files at it, approved outside the system by the genesis record and kept
outside the repository, in the verifier's and the service's settings.  The
chain then follows the first-parent history of the ref.  A change to one of
the files is believed only if it is signed, by the roles `min_roles` names
for `qms-config`, under the versions in force just before it: its records
must name the registry and policy then in force, and are checked with the
keys and TSA roots then in force.  Requiring the versions then in force,
rather than any version ever trusted, is what stops an unsigned revert to an
older registry, whose own signatures name older versions.

A change that is not believed is reported, and the versions before it stay
in force.  A signed change that would leave the configuration unusable (for
example a policy with no roles for `qms-config`) is not believed either.
"""

import tomllib
from dataclasses import dataclass, field

from .docparse import CONFIG_FILES, CONFIG_KIND, config_document
from .errors import PolicyError, ToolError

UNCHAINED_WARNING = (
    "trust is taken from the ref's own history, not from genesis pins and "
    "the chain of signed changes; for development only")


@dataclass(frozen=True)
class Pins:
    genesis_commit: str
    blobs: dict

    @classmethod
    def from_toml(cls, text):
        try:
            doc = tomllib.loads(text)
        except tomllib.TOMLDecodeError as e:
            raise PolicyError(f"pins: {e}") from None
        blobs = doc.get("blobs")
        if (not isinstance(doc.get("genesis_commit"), str)
                or not isinstance(blobs, dict)
                or set(blobs) != set(CONFIG_FILES)):
            raise PolicyError("pins: need genesis_commit and a [blobs] table "
                              "naming the four .qms/ files")
        return cls(doc["genesis_commit"], dict(blobs))

    def to_toml(self):
        lines = ["# Genesis pins: copy the values into the genesis record.",
                 f'genesis_commit = "{self.genesis_commit}"', "", "[blobs]"]
        lines += [f'"{p}" = "{self.blobs[p]}"' for p in CONFIG_FILES]
        return "\n".join(lines) + "\n"


def pins_at(repo, rev):
    """Pins for the `.qms/` files at a commit (for the genesis record)."""
    commit = repo.rev_parse_commit(rev)
    blobs = {p: repo.blob_at(commit, p) for p in CONFIG_FILES}
    missing = [p for p, b in blobs.items() if b is None]
    if missing:
        raise PolicyError(f"missing at {commit[:12]}: {', '.join(missing)}")
    return Pins(commit, blobs)


@dataclass
class ChainEvent:
    commit: str
    path: str
    blob: str | None
    accepted: bool
    reason: str
    signatures: list = field(default_factory=list)


@dataclass
class TrustSet:
    mode: str  # "genesis" or "unchained-history"
    current: dict  # path -> the blob in force at the end of the chain
    trusted: dict  # path -> every blob that has been in force
    genesis_commit: str | None = None
    events: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    def allows(self, path, blob):
        return blob in self.trusted.get(path, set())

    @property
    def warning(self):
        return UNCHAINED_WARNING if self.mode == "unchained-history" else None

    @classmethod
    def in_force(cls, blobs):
        """Only the given versions: what a change must be signed under."""
        return cls("in-force", dict(blobs), {p: {b} for p, b in blobs.items()})


def from_history(repo, rev):
    """Development mode: every version in the ref's own history."""
    commit = repo.rev_parse_commit(rev)
    current = {p: repo.blob_at(commit, p) for p in CONFIG_FILES}
    trusted = {p: set(repo.path_history(commit, p)) for p in CONFIG_FILES}
    return TrustSet("unchained-history", current, trusted)


def build_chain(repo, rev, pins):
    """Follows the chain of signed changes from the genesis pins to `rev`."""
    from .verify import Verifier, load_config  # verify imports this module

    ts = TrustSet("genesis", dict(pins.blobs),
                  {p: {b} for p, b in pins.blobs.items()},
                  genesis_commit=pins.genesis_commit)
    try:
        commit = repo.rev_parse_commit(rev)
        on_line = pins.genesis_commit in repo.first_parent_commits(commit)
    except ToolError as e:
        ts.errors.append(str(e))
        return ts
    if not on_line:
        ts.errors.append(f"genesis commit {pins.genesis_commit[:12]} is not "
                         f"on the first-parent history of {rev}")
        return ts
    at_genesis = {p: repo.blob_at(pins.genesis_commit, p)
                  for p in CONFIG_FILES}
    if at_genesis != pins.blobs:
        ts.errors.append("the genesis pins do not match the files at the "
                         "genesis commit")
        return ts
    config, errors = load_config(repo, ts.current)
    if config is None:
        ts.errors += [f"genesis configuration: {e}" for e in errors]
        return ts

    for c, changes in repo.first_parent_changes(pins.genesis_commit, commit,
                                                ".qms/"):
        accepted = {}
        events = []
        for path in CONFIG_FILES:
            if path not in changes or changes[path] == ts.current[path]:
                continue  # unchanged, or back to the version in force
            blob = changes[path]
            if blob is None:
                events.append(ChainEvent(c, path, None, False,
                                         "deleted; the version in force "
                                         "stays"))
                continue
            verifier = Verifier(repo, TrustSet.in_force(ts.current), config)
            result = verifier.verify_document(
                config_document(path, repo.cat_blob(blob)), CONFIG_KIND, {},
                check_table=False)
            if result.complete:
                who = ", ".join(f"{r.filled_by.person_id} ({r.role})"
                                for r in result.rows)
                event = ChainEvent(c, path, blob, True, f"signed by {who}",
                                   result.signatures)
                accepted[path] = blob
            else:
                event = ChainEvent(
                    c, path, blob, False,
                    "not signed under the configuration in force",
                    result.signatures)
            events.append(event)
        if accepted:
            candidate = {**ts.current, **accepted}
            new_config, errors = load_config(repo, candidate)
            if new_config is None:
                for event in events:
                    if event.accepted:
                        event.accepted = False
                        event.reason = ("signed, but the configuration would "
                                        "be unusable: " + "; ".join(errors))
            else:
                ts.current, config = candidate, new_config
                for path, blob in accepted.items():
                    ts.trusted[path].add(blob)
        ts.events += events
    return ts
