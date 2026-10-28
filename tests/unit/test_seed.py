"""The demo setup step's pure parts: the snapshot, the people, and the
.qms/ files it writes."""

import json
from datetime import date
from pathlib import Path

from demo.seed import __main__ as seed
from demo.seed.obsqms import release_files
from demo.seed.people import PEOPLE
from qms_signer.core.docparse import parse_document
from qms_signer.core.policy import parse_policy, parse_registry

DEMO = Path(__file__).resolve().parents[2] / "demo"


def test_the_snapshot_gives_seventeen_signable_documents():
    files = release_files(DEMO / "obs-qms.bundle", "2026-11-04")
    docs = {p: d for p, d in files.items() if p.endswith(".md")}
    assert len(docs) == 17
    assert set(files) - set(docs) == {"media/qm-fig1.png"}
    for path, data in docs.items():
        doc = parse_document(path, data)
        assert path.startswith(doc.doc_id + "--")
        assert (doc.revision, doc.effective_date) == ("1", "2026-11-04")
        assert doc.unsignable_reasons() == []
        assert b"__NewInstitute__" in data or doc.doc_id != "QM-001"
    qm = parse_document("QM-001--QualityManual.md",
                        files["QM-001--QualityManual.md"])
    assert qm.title == "__NewInstitute__ Quality Manual"
    assert qm.assets == ["media/qm-fig1.png"]


def test_the_realm_and_the_seed_name_the_same_people():
    realm = json.loads((DEMO / "keycloak/realm-demo.json").read_text())
    users = {u["username"]: u for u in realm["users"]}
    assert set(users) == {p.username for p in PEOPLE}
    for p in PEOPLE:
        u = users[p.username]
        assert u["id"] == p.keycloak_id
        assert f"{u['firstName']} {u['lastName']}" == p.legal_name
        assert u["email"] == p.email


class FakeSettings:
    issuer = "http://keycloak.localhost:8080/realms/demo"


def test_the_genesis_policy_and_registry_pass_the_verifier():
    policy = parse_policy(seed.dump(seed.POLICY).encode())
    ids = {p.username: n for n, p in enumerate(PEOPLE, 8)}
    registry = parse_registry(seed.dump(
        seed.registry(ids, FakeSettings(), date(2026, 10, 28))).encode())
    assert registry.check_against(policy) == []
    carol = registry.people["p-carol"]
    assert carol.holds("QA Representative", "qms-config")
    assert registry.people["p-dave"].holds("Approver", "sop")
    assert not registry.people["p-dave"].holds("Approver", "qm")
    assert registry.people["p-mallory"].roles == {}
