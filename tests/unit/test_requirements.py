from datetime import datetime, timedelta, timezone

import pytest

from qms_signer.core.errors import DocumentError
from qms_signer.core.policy import parse_policy
from qms_signer.core.requirements import Candidate, assign, required_rows
from tests.support.demo import POLICY, dump_yaml

T0 = datetime(2026, 10, 28, 12, tzinfo=timezone.utc)
TABLE = ["Author", "Approver", "QA Representative"]


def policy(**changes):
    return parse_policy(dump_yaml({**POLICY, **changes}))


def cand(person, role, minutes):
    return Candidate(f"sig/{role}/{person}", role, person,
                     T0 + timedelta(minutes=minutes))


def test_min_roles_add_a_row_the_table_lacks():
    rows = required_rows(["Author", "Approver"], "sop", policy())
    assert [(r.role, r.source) for r in rows] == [
        ("Author", "table"), ("Approver", "table"),
        ("QA Representative", "policy")]


def test_table_rows_already_meeting_min_roles_add_nothing():
    rows = required_rows(TABLE, "sop", policy())
    assert [r.source for r in rows] == ["table"] * 3


def test_unknown_table_role():
    with pytest.raises(DocumentError, match="Reviewer"):
        required_rows(["Reviewer"], "sop", policy())


def test_qms_config_rows_come_from_the_policy_only():
    rows = required_rows([], "qms-config", policy())
    assert [r.role for r in rows] == ["QA Representative"]


def test_complete_assignment():
    a = assign(required_rows(TABLE, "sop", policy()),
               [cand("p-alice", "Author", 1), cand("p-bob", "Approver", 2),
                cand("p-carol", "QA Representative", 3)], policy())
    assert a.complete and not a.excluded


def test_author_may_also_approve_by_default():
    a = assign(required_rows(TABLE, "sop", policy()),
               [cand("p-alice", "Author", 1), cand("p-alice", "Approver", 2),
                cand("p-carol", "QA Representative", 3)], policy())
    assert a.complete


def test_one_row_per_person():
    a = assign(required_rows(TABLE, "sop", policy(one_row_per_person=True)),
               [cand("p-alice", "Author", 1), cand("p-alice", "Approver", 2),
                cand("p-carol", "QA Representative", 3)],
               policy(one_row_per_person=True))
    assert not a.complete
    assert "one row per person" in a.excluded[0][1]


def test_separation_of_duties_leaves_out_the_later_signature():
    a = assign(required_rows(TABLE, "sop", policy()),
               [cand("p-alice", "Author", 1),
                cand("p-alice", "QA Representative", 2),
                cand("p-bob", "Approver", 3)], policy())
    assert not a.complete
    (left_out, why), = a.excluded
    assert left_out.role == "QA Representative"
    assert "separation of duties" in why


def test_rows_of_one_role_fill_in_tsa_order():
    rows = required_rows(["Author", "Approver", "Approver",
                          "QA Representative"], "sop", policy())
    a = assign(rows, [cand("p-dave", "Approver", 5),
                      cand("p-bob", "Approver", 2),
                      cand("p-eve", "Approver", 9)], policy())
    approvers = [r.filled_by.person_id for r in a.rows if r.role == "Approver"]
    assert approvers == ["p-bob", "p-dave"]
    assert a.excluded[0][0].person_id == "p-eve"
    assert "already filled" in a.excluded[0][1]


def test_a_role_the_document_does_not_need():
    a = assign(required_rows(["Author"], "wi", policy()),
               [cand("p-bob", "Approver", 1)], policy())
    assert "no Approver row" in a.excluded[0][1]
