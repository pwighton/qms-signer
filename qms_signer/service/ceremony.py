"""The signing page's view of a pull request, for one person (design plan,
Step 3).

Every document and every row is shown, each marked as signed (by whom and
when), as a row this person can sign, or with the reason they cannot.
Documents with rows they can sign come first.  Who may sign is decided by
the registry and policy in force on the controlled branch, as for the
signatures themselves.  `plan` checks the rows ticked, both when Sign is
clicked and again just before the signatures are made.
"""

from dataclasses import dataclass, field
from datetime import datetime

from ..core.requirements import Candidate
from .reconcile import row_anchor


@dataclass
class RowView:
    role: str
    anchor: str
    signer: str | None = None
    signed_at: datetime | None = None
    yours: bool = False
    can_sign: bool = False
    reason: str | None = None
    waiting: bool = False  # signed; counts once the login key is confirmed


@dataclass
class DocView:
    state: object  # reconcile.DocState
    rows: list[RowView] = field(default_factory=list)

    @property
    def can_sign(self):
        return any(r.can_sign for r in self.rows)


def person_for(config, forge_user_id):
    """The registry entry for a Forgejo account number, or None."""
    if config is None:
        return None
    for person in config.registry.people.values():
        if person.forge_user_id == forge_user_id:
            return person
    return None


def why_not(person, role, kind, mine, offered, config, now):
    """Why this person cannot sign a row of this role, or None if they can.
    `mine` are their signatures that count on this document; `offered` the
    roles already offered to them on it."""
    policy, registry = config.policy, config.registry
    if person is None:
        return "You are not in the signer registry"
    if not person.valid_at(now):
        return "Your signing rights are not in force at present"
    if registry.revocation(person.id, now):
        return "Your signing rights are revoked"
    if not person.holds(role, kind):
        return f"You do not hold the {role} role for {kind} documents"
    for c in mine:
        if c.role == role:
            return f"You already signed as {role} on this document"
        if policy.one_row_per_person:
            return ("You already signed a row of this document, and the "
                    "policy allows one row per person")
        if policy.conflicts(c.role, role):
            return f"You signed as {c.role}, so you cannot also sign as {role}"
    if role in offered:
        return (f"You can sign only one {role} row; another person must sign "
                "this one")
    return None


def _mine(ds, person):
    """The person's signatures on a document that count, or will once the
    login system's key is confirmed."""
    if person is None:
        return []
    return [c for c in [r.filled_by for r in ds.rows if r.filled_by]
            + ds.waiting if c.person_id == person.id]


def document_view(pull, ds, person, now):
    view = DocView(ds)
    mine = _mine(ds, person)
    waiting = list(ds.waiting)
    offered = set()
    for i, row in enumerate(ds.rows):
        rv = RowView(row.role, row_anchor(ds, i))
        c = row.filled_by
        w = None if c else next((s for s in waiting if s.role == row.role),
                                None)
        if c:
            rv.signer = pull.person_name(c.person_id)
            rv.signed_at = c.gen_time
            rv.yours = c in mine
        elif ds.problems:
            rv.reason = ("This document cannot be signed until its problems "
                         "are fixed")
        elif w:
            waiting.remove(w)
            rv.waiting = True
            rv.yours = w in mine
            rv.reason = (f"Signed by {pull.person_name(w.person_id)}"
                         + (" (you)" if rv.yours else "") + "; the signature "
                         "counts once the login system's signing key is "
                         "confirmed, usually within a few minutes")
        else:
            rv.reason = why_not(person, row.role, ds.kind, mine, offered,
                                pull.config, now)
            if rv.reason is None:
                rv.can_sign = True
                offered.add(row.role)
        view.rows.append(rv)
    if pull.config:
        for rv in view.rows:
            others = [r for r in offered
                      if r != rv.role and pull.config.policy.conflicts(
                          r, rv.role)]
            if rv.can_sign and others:
                rv.reason = (f"You can sign this or the {others[0]} row, "
                             "not both")
    return view


def pull_view(pull, person, now):
    views = [document_view(pull, ds, person, now) for ds in pull.documents]
    return sorted(views, key=lambda v: not v.can_sign)


class CannotSign(ValueError):
    """A row the person ticked cannot be signed; the message says why."""


def plan(pull, person, wanted, now):
    """Checks the rows a person wants to sign, as (path, role) pairs, the
    way the page offers them: the document is signable, the person may sign
    a row of that role, separation of duties holds across the rows chosen
    together, and a row of that role is still unsigned.  Returns
    (DocState, role) pairs, or raises CannotSign."""
    by_path = {d.path: d for d in pull.documents}
    planned = {}
    chosen = []
    for path, role in wanted:
        ds = by_path.get(path)
        if ds is None or ds.result is None:
            raise CannotSign(f"{path} is not part of this pull request")
        if ds.problems:
            raise CannotSign(f"{ds.label} cannot be signed: "
                             + "; ".join(ds.problems))
        mine = _mine(ds, person) + planned.get(path, [])
        reason = why_not(person, role, ds.kind, mine, set(), pull.config,
                         now)
        if reason:
            raise CannotSign(f"{ds.label}, {role}: {reason}")
        free = sum(1 for r in ds.rows
                   if r.role == role and r.filled_by is None) - sum(
            1 for s in ds.waiting if s.role == role)
        if free < 1:
            raise CannotSign(f"{ds.label}: every {role} row is signed "
                             "already")
        planned.setdefault(path, []).append(
            Candidate("planned", role, person.id, now))
        chosen.append((ds, role))
    return chosen
