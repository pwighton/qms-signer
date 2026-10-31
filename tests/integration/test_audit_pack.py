"""The audit pack (audit_pack.py): the signatures in scope with their login
evidence checked again, the whole log's chain, and the extract."""

import json
import re

from joserfc.jwk import RSAKey

from qms_signer.service import audit, audit_pack, evidence

from tests.integration.test_service_oidc import SUB, sign_with  # noqa: F401
from tests.integration.test_service_oidc import site  # noqa: F401
from tests.support.service import FULL


def pack_for(h, **sel):
    return audit_pack.build(h.svc, h.svc.connect(), FULL,
                            audit_pack.Selection(**sel), [])


def test_a_signing_by_oidc_checks_out_in_the_pack(site, tmp_path):
    h = site
    sign_with(h)  # Bob signs SOP-002 as Approver
    pack = pack_for(h, doc="SOP-002")
    [s] = pack.signatures
    assert (s.record.signer_id, s.record.role) == ("p-bob", "Approver")
    status, detail = s.evidence
    assert status == "OK", detail
    assert "verified against the provider's keys as stored" in detail
    # The provider rotates its keys: the stored ones still check the token.
    h.idp.key = RSAKey.generate_key(2048, parameters={"kid": "k2"})
    assert audit_pack.check_evidence(h.cfg.state_dir, s.record)[0] == "OK"
    events = [e["event"] for e in pack.entries]
    assert events == ["intent", "reauth.ok", "signature.created"]
    paths = audit_pack.write(h.svc, pack, tmp_path / "pack")
    assert [p.name for p in paths] == [
        "audit-pack.md", "audit-log.csv", "signature-report-SOP-002.md"]
    text = paths[0].read_text()
    assert "its chain is intact" in text
    assert re.search(r"\| SOP-002 \| 1 \| Approver \| Bob Jones \(p-bob\) "
                     r"\| [0-9T:Z-]+ \| oidc \| OK: ID token", text)
    assert len(paths[1].read_text().splitlines()) == 4  # a header, 3 rows


def test_a_reply_that_does_not_match_is_a_problem(site):
    h = site
    sign_with(h)
    [s] = pack_for(h, doc="SOP-002").signatures
    hexd = s.record.auth_evidence.removeprefix("sha256:")
    path = evidence.path_for(h.cfg.state_dir, "oidc", hexd)
    stored = json.loads(path.read_text())
    stored["reply"] = stored["reply"][:-2] + "AA"
    path.write_text(json.dumps(stored))
    assert audit_pack.check_evidence(h.cfg.state_dir, s.record) == (
        "PROBLEM", "the stored reply does not match Auth-Evidence")
    path.unlink()
    assert audit_pack.check_evidence(h.cfg.state_dir, s.record)[0] == \
        "PROBLEM"


def test_the_whole_chain_is_checked_and_others_failures_left_out(site):
    h = site
    sign_with(h)
    conn = h.svc.connect()
    audit.append(conn, "reauth.fail", method="oidc", forge_user_id=11,
                 intent="x" * 64, reason="Dave's typo")
    conn.execute("UPDATE audit SET data = '{}' WHERE id = 4")  # Dave's
    pack = pack_for(h, doc="SOP-002")
    assert "entry 4 has been changed" in pack.chain
    assert all(e["id"] != 4 for e in pack.entries)
    # With dates alone, every entry in the range is in the extract.
    everything = pack_for(h, since=pack.signatures[0].record.signed_at
                          .replace(hour=0, minute=0, second=0))
    assert any(e["id"] == 4 for e in everything.entries)
