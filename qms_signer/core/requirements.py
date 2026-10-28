"""Which rows a document needs, and which signatures fill them.

The required rows are the Approvals table's rows plus any the policy always
requires for the document's kind (`min_roles`), so a pull request cannot
delete its own QA row.  Valid signatures fill rows of their role in TSA-time
order.  A signature that would break separation of duties against one that
already counts is left out; so is one with no row left to fill.
"""

from dataclasses import dataclass, field
from datetime import datetime

from .errors import DocumentError


@dataclass(frozen=True)
class Candidate:
    tag: str
    role: str
    person_id: str
    gen_time: datetime


@dataclass
class Row:
    role: str
    source: str  # "table" or "policy"
    filled_by: Candidate | None = None


@dataclass
class Assignment:
    rows: list[Row]
    excluded: list[tuple[Candidate, str]] = field(default_factory=list)

    @property
    def complete(self):
        return all(r.filled_by for r in self.rows)


def required_rows(table_roles, kind, policy):
    """Rows the document needs, in table order, then policy additions."""
    for role in table_roles:
        if role not in policy.roles:
            raise DocumentError(f"Approvals table role {role!r} is not in "
                                "the policy")
    rows = [Row(role, "table") for role in table_roles]
    for role, minimum in policy.required_counts(kind).items():
        have = sum(1 for r in table_roles if r == role)
        rows += [Row(role, "policy") for _ in range(minimum - have)]
    return rows


def assign(rows, candidates, policy):
    """Fills rows with valid signatures; returns rows and the left-outs."""
    result = Assignment(rows)
    counted = []
    for cand in sorted(candidates, key=lambda c: (c.gen_time, c.tag)):
        reason = None
        if not any(r.role == cand.role for r in rows):
            reason = f"the document has no {cand.role} row"
        for other in counted:
            if reason or other.person_id != cand.person_id:
                continue
            if other.role == cand.role:
                reason = f"{cand.person_id} already fills a {cand.role} row"
            elif policy.one_row_per_person:
                reason = (f"{cand.person_id} already fills a row "
                          "(one row per person)")
            elif policy.conflicts(other.role, cand.role):
                reason = (f"separation of duties: {cand.person_id} signed as "
                          f"{other.role}, so cannot also sign as {cand.role}")
        free = next((r for r in rows
                     if r.role == cand.role and r.filled_by is None), None)
        if not reason and free is None:
            reason = f"every {cand.role} row is already filled"
        if reason:
            result.excluded.append((cand, reason))
            continue
        free.filled_by = cand
        counted.append(cand)
    return result
