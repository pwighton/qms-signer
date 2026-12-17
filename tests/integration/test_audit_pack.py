"""The audit pack (audit_pack.py): the signatures in scope with their login
evidence checked again, the whole log's chain, and the extract."""

import dataclasses
import json
import re

from joserfc.jwk import RSAKey

from qms_signer.core.verify import Verifier
from qms_signer.service import audit, audit_pack, evidence
from qms_signer.service.reconcile import load_trusted

from tests.integration.test_service_oidc import SUB, sign_with  # noqa: F401
from tests.integration.test_service_oidc import site  # noqa: F401
from tests.support.demo import ISS
from tests.support.service import FULL


def check(h, record):
    mirror = h.svc.mirrors[FULL]
    mirror.sync_tags()
    trust, config, _ = load_trusted(mirror.repo, mirror.branch_ref,
                                    mirror.cfg.pins)
    return audit_pack.check_evidence(Verifier(mirror.repo, trust, config),
                                     record)


def pack_for(h, **sel):
    return audit_pack.build(h.svc, h.svc.connect(), FULL,
                            audit_pack.Selection(**sel), [])


def test_a_signing_by_oidc_checks_out_in_the_pack(site, tmp_path,
                                                  confirm_logins):
    h = site
    sign_with(h)  # Bob signs SOP-002 as Approver
    # Until the confirmer has recorded the login system's key, the login
    # is not established.
    [s] = pack_for(h, doc="SOP-002").signatures
    assert s.evidence == ("PROBLEM", "the login system's reply is not "
                          f"signed by a confirmed key of {ISS}")
    confirm_logins(h)
    h.check(1)  # the worker fetches the confirmation
    pack = pack_for(h, doc="SOP-002")
    [s] = pack.signatures
    assert (s.record.signer_id, s.record.role) == ("p-bob", "Approver")
    status, detail = s.evidence
    assert status == "OK", detail
    assert re.match(r"ID token signed by \S+, verified with its key "
                    r"[0-9a-f]{16} \(confirmed [0-9T:Z-]+, tag "
                    r"loginkey/oidc/[0-9a-f]{64}\)", detail)
    # The provider rotates its keys: the confirmed one still checks the
    # token.
    h.idp.key = RSAKey.generate_key(2048, parameters={"kid": "k2"})
    assert check(h, s.record)[0] == "OK"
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


def test_nothing_is_taken_from_the_services_server(site, confirm_logins):
    """The reply is read from the repository and checked with the key the
    confirmer recorded: the evidence store on the server plays no part."""
    h = site
    sign_with(h)
    confirm_logins(h)
    [s] = pack_for(h, doc="SOP-002").signatures
    hexd = s.record.auth_evidence.removeprefix("sha256:")
    path = evidence.path_for(h.cfg.state_dir, "oidc", hexd)
    stored = json.loads(path.read_text())
    stored["reply"] = stored["reply"][:-2] + "AA"
    path.write_text(json.dumps(stored))
    assert check(h, s.record)[0] == "OK"
    path.unlink()
    assert check(h, s.record)[0] == "OK"


def test_a_signature_without_its_evidence_object_is_a_problem(
        site, confirm_logins):
    h = site
    sign_with(h)
    confirm_logins(h)
    [s] = pack_for(h, doc="SOP-002").signatures
    hexd = s.record.auth_evidence.removeprefix("sha256:")
    assert check(h, s.record)[0] == "OK"
    h.svc.mirrors[FULL].repo.run("update-ref", "-d", f"refs/tags/ev/{hexd}")
    h.remote_git("update-ref", "-d", f"refs/tags/ev/{hexd}")
    status, detail = check(h, s.record)
    assert status == "PROBLEM"
    assert f"ev/{hexd} is not in the repository" in detail


def test_a_reply_for_one_document_cannot_back_another(site):
    """A genuine reply names its intent, and the intent lists what was
    signed: a record for other content that points to it is refused."""
    h = site
    sign_with(h)
    [s] = pack_for(h, doc="SOP-002").signatures
    for changes in ({"document": "SOP-003"}, {"blob": "0" * 40},
                    {"role": "QA Representative"}, {"signer_id": "p-carol"}):
        forged = dataclasses.replace(s.record, **changes)
        status, detail = check(h, forged)
        assert status == "PROBLEM" and "its intent" in detail, detail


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
