"""The audit log's anchor (design plan, *The audit log*): when the worker
makes one, what it pushes and emails, and that a rewritten log no longer
matches it, even with its chain rebuilt."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from qms_signer.cli.signer_main import _anchors
from qms_signer.service import anchor, audit
from qms_signer.service.config import AuditAnchor


@pytest.fixture
def site(signing_harness):
    h = signing_harness
    h.publish_main()
    h.conn = h.svc.connect()
    return h


TODAY = datetime.now(timezone.utc).date()


def activity(h):
    audit.append(h.conn, "identify", forge_user_id=9)


def test_when_an_anchor_is_due(site):
    h = site
    daily = AuditAnchor(interval_days=1, only_with_activity=True)
    assert not anchor.due(h.conn, daily, TODAY)  # an empty log
    activity(h)
    assert anchor.due(h.conn, daily, TODAY)
    anchor.make(h.svc, h.conn)
    assert not anchor.due(h.conn, daily, TODAY)  # one a day at most
    tomorrow = TODAY + timedelta(days=1)
    # Only the anchor's own entry since: nothing to anchor.
    assert not anchor.due(h.conn, daily, tomorrow)
    assert anchor.due(h.conn, AuditAnchor(1, only_with_activity=False),
                      tomorrow)
    activity(h)
    assert anchor.due(h.conn, daily, tomorrow)
    weekly = AuditAnchor(interval_days=7)
    assert not anchor.due(h.conn, weekly, TODAY + timedelta(days=3))
    assert anchor.due(h.conn, weekly, TODAY + timedelta(days=7))
    assert not anchor.due(h.conn, AuditAnchor(interval_days=0), tomorrow)


def test_an_anchor_is_pushed_signed_timestamped_and_emailed(site):
    h = site
    activity(h)
    activity(h)
    data = anchor.make(h.svc, h.conn)
    name = f"audit/{TODAY.isoformat()}"
    assert data["tag"] == name and data["entry"] == 2
    assert h.remote_git("tag", "-l", "audit/*") == name
    to, subject, body = h.sent[-1]
    assert to == ["carol@demo.localhost"]
    assert subject == f"qms-signer: audit log anchored ({TODAY})"
    assert f"Fingerprint: {data['hash']}" in body
    # It checks out: the token, the service's signature, the fingerprint.
    anchors = _anchors(h.svc)
    assert [(a.tag, a.entry, a.problems) for a in anchors] == [
        (name, 2, [])]
    assert anchor.check(h.conn, anchors) == []
    newest, after = anchor.since_latest(h.conn, anchors)
    assert (newest.tag, after) == (name, 1)  # the anchor's own entry
    events = [e["event"] for e in audit.entries(h.conn)]
    assert events == ["identify", "identify", "anchor"]


def test_a_rewritten_log_no_longer_matches_its_anchor(site):
    h = site
    activity(h)
    audit.append(h.conn, "reauth.fail", forge_user_id=9, reason="wrong")
    activity(h)
    anchor.make(h.svc, h.conn)
    # Someone with the server rewrites entry 2 and rebuilds the chain.
    rows = list(audit.entries(h.conn))
    rows[1]["data"] = {"forge_user_id": 9, "reason": "nothing to see"}
    prev = audit.GENESIS
    for row in rows:
        digest = audit.entry_hash(prev, row["id"], row["time"],
                                  row["event"], row["data"])
        h.conn.execute("UPDATE audit SET data = ?, prev = ?, hash = ? "
                       "WHERE id = ?", (json.dumps(row["data"],
                                                   sort_keys=True),
                                        prev, digest, row["id"]))
        prev = digest
    assert audit.verify(h.conn)[0] == []  # the chain alone looks fine
    problems = anchor.check(h.conn, _anchors(h.svc))
    assert problems == [f"audit/{TODAY}: entry 3 no longer matches the "
                        "anchored fingerprint"]


def test_one_anchor_a_day_and_none_without_a_tsa(site):
    h = site
    activity(h)
    anchor.make(h.svc, h.conn)
    with pytest.raises(anchor.AnchorError, match="exists already"):
        anchor.make(h.svc, h.conn)
    h.cfg.tsa_urls = ["http://127.0.0.1:9/nothing-here"]
    later = datetime.now(timezone.utc) + timedelta(days=1)
    with pytest.raises(anchor.AnchorError, match="timestamping authority"):
        anchor.make(h.svc, h.conn, now=later)


def test_the_worker_anchors_when_due_and_restores_a_deleted_anchor(site):
    h = site
    activity(h)
    h.worker.housekeeping()
    name = f"audit/{TODAY}"
    assert h.remote_git("tag", "-l", "audit/*") == name
    h.worker.housekeeping()  # not due again today
    assert len([e for e in audit.entries(h.conn)
                if e["event"] == "anchor"]) == 1
    h.remote_git("tag", "-d", name)
    h.worker.check_branch("demo-institute/obs-qms")
    assert h.remote_git("tag", "-l", "audit/*") == name
