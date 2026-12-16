import copy
from datetime import datetime, timezone

import pytest

from qms_signer.core.errors import PolicyError
from qms_signer.core.policy import (auth_subject_matches, parse_policy,
                                    parse_registry)
from tests.support.demo import ISS, POLICY, REGISTRY, dump_yaml


def policy(**changes):
    p = copy.deepcopy(POLICY)
    p.update(changes)
    return parse_policy(dump_yaml(p))


def registry(people=None, **changes):
    r = copy.deepcopy(REGISTRY)
    if people is not None:
        r["people"] = people
    r.update(changes)
    return parse_registry(dump_yaml(r))


def t(s):
    return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)


def test_demo_policy():
    p = policy()
    assert set(p.kinds) == {"qm", "sop", "wi"}
    assert p.roles["Approver"].slug == "approver"
    assert p.role_by_slug("qa-representative").meaning == "QA Approval"
    assert p.kind_for_path("SOP-002--X.md") == "sop"
    assert p.kind_for_path("QM-001--QualityManual.md") == "qm"
    assert p.kind_for_path("sub/SOP-002--X.md") is None  # * stays in a segment
    assert p.kind_for_path("README.md") is None
    assert p.doc_id_allowed("sop", "SOP-002")
    assert not p.doc_id_allowed("sop", "SOP-2")
    assert p.doc_id_allowed("qms-config", "QMS-SIGNERS")
    assert p.conflicts("QA Representative", "Author")
    assert not p.conflicts("Author", "Approver")
    assert not p.one_row_per_person


def test_duplicate_keys_are_rejected():
    text = dump_yaml(POLICY) + b"max_tsa_skew_s: 3600\n"
    with pytest.raises(PolicyError, match="duplicate key"):
        parse_policy(text)


@pytest.mark.parametrize("changes, error", [
    ({"extra": 1}, "unknown keys"),
    ({"version": 2}, "version"),
    ({"min_roles": {"sop": {"QA Representative": 1}}}, "qms-config"),
    ({"min_roles": {"qms-config": {}}}, "qms-config"),
    ({"min_roles": {"qms-config": {"Auditor": 1}}}, "unknown role"),
    ({"min_roles": {"xyz": {"Author": 1}, "qms-config": {"Author": 1}}},
     "unknown kind"),
    ({"kinds": {"qms-config": {"paths": [".qms/*"], "id_regex": "x"}}},
     "built in"),
    ({"separation_of_duties": [["Author", "Author"]]}, "two different"),
    ({"methods_allowed": ["password"]}, "methods_allowed"),
    ({"max_tsa_skew_s": 0}, "positive"),
    ({"roles": POLICY["roles"] + [POLICY["roles"][0]]}, "repeated"),
    ({"login_systems": {}}, "expected a list"),
    ({"login_systems": [{"method": "forgejo"}]}, "method"),
    ({"login_systems": [{"method": "oidc", "issuer": "https://a.test"}]},
     "missing keys"),
    ({"login_systems": [{"method": "oidc", "issuer": "a.test",
                         "client_id": "x"}]}, "not allowed"),
    ({"login_systems": [{"method": "oidc", "issuer": "https://a.test",
                         "client_id": "x", "client_secret": "y"}]},
     "unknown keys"),
    ({"login_systems": [{"method": "oidc", "issuer": "https://a.test",
                         "client_id": "x"}] * 2}, "named twice"),
    ({"login_systems": [{"method": "saml", "entity_id": "idp",
                         "metadata_url": "idp/metadata",
                         "sp_entity_id": "sp"}]}, "not allowed"),
])
def test_policy_errors(changes, error):
    with pytest.raises(PolicyError, match=error):
        policy(**changes)


def test_login_systems_name_the_issuer_and_the_service():
    p = policy()
    oidc = p.login_system("oidc", ISS)
    assert (oidc.audience, oidc.metadata_url) == ("qms-signer-oidc", None)
    saml = p.login_system("saml", ISS)
    assert (saml.audience, saml.metadata_url) == (
        "qms-signer-saml", f"{ISS}/protocol/saml/descriptor")
    assert p.login_system("oidc", "https://elsewhere.test") is None
    assert policy(login_systems=[]).login_systems == ()
    # A trailing slash on the issuer is not part of its name.
    p = policy(login_systems=[{"method": "oidc", "issuer": ISS + "/",
                               "client_id": "x"}])
    assert p.login_system("oidc", ISS).audience == "x"


def test_a_path_in_two_kinds_is_an_error():
    p = policy(kinds={"sop": {"paths": ["SOP-*.md"], "id_regex": "SOP-.*"},
                      "any": {"paths": ["*.md"], "id_regex": ".*"}},
               min_roles={"qms-config": {"QA Representative": 1}})
    with pytest.raises(PolicyError, match="more than one kind"):
        p.kind_for_path("SOP-002--X.md")


def test_demo_registry():
    r = registry()
    bob = r.people["p-bob"]
    assert bob.holds("Approver", "sop") and not bob.holds("Approver",
                                                          "qms-config")
    assert bob.valid_at(t("2026-06-01T00:00:00"))
    assert not bob.valid_at(t("2025-12-31T23:59:59"))
    assert r.check_against(policy()) == []
    sub = dict(bob.identities[0])["sub"]
    assert auth_subject_matches(bob, "oidc", f"iss={ISS}; sub={sub}")
    assert not auth_subject_matches(bob, "oidc", f"iss={ISS}; sub=other")
    assert auth_subject_matches(bob, "forgejo", "user_id=9")
    assert not auth_subject_matches(bob, "forgejo", "user_id=8")


def person(pid="p-x", uid=99, **extra):
    p = {"id": pid, "legal_name": "X", "email": "x@demo.localhost",
         "forge": {"user_id": uid, "username": pid}, "roles": [],
         "valid_from": "2026-01-01"}
    p.update(extra)
    return p


@pytest.mark.parametrize("people, error", [
    ([person(), person()], "repeated"),
    ([person("p-a", 1), person("p-b", 1)], "forge user"),
    ([person("p-a", 1, identities=[{"method": "oidc", "iss": "i", "sub": "s"}]),
      person("p-b", 2, identities=[{"method": "oidc", "iss": "i",
                                    "sub": "s"}])], "identity also"),
    ([person(identities=[{"method": "saml", "issuer": "i"}])], "either"),
    ([person(identities=[{"method": "saml", "issuer": "i", "nameid": "n",
                          "attribute": "a", "value": "v"}])], "either"),
    ([person(identities=[{"method": "ldap"}])], "oidc or saml"),
    ([person(roles=[{"role": "Author", "kinds": ["sop"]},
                    {"role": "Author", "kinds": ["qm"]}])], "twice"),
    ([person(nickname="x")], "unknown keys"),
    ([person(legal_name="Alice | Smith")], r"may not contain '\|'"),
    ([person(id="P X")], "not allowed"),
])
def test_registry_errors(people, error):
    with pytest.raises(PolicyError, match=error):
        registry(people)


def test_saml_identities():
    r = registry([person(identities=[
        {"method": "saml", "issuer": "idp", "attribute": "kc_user_id",
         "value": "abc"}])])
    x = r.people["p-x"]
    assert auth_subject_matches(
        x, "saml", "issuer=idp; attribute=kc_user_id; value=abc")
    assert not auth_subject_matches(
        x, "saml", "issuer=idp; attribute=kc_user_id; value=abd")


def test_registry_kinds_must_be_in_the_policy():
    r = registry([person(roles=[{"role": "Approver", "kinds": ["study"]},
                                {"role": "Auditor", "kinds": ["sop"]}])])
    errors = r.check_against(policy())
    assert any("kind 'study'" in e for e in errors)
    assert any("unknown role 'Auditor'" in e for e in errors)


def test_revocation():
    r = registry(revoked=[{"id": "p-bob", "since": "2026-03-01T00:00:00Z",
                           "reason": "credentials disclosed"}])
    assert r.revocation("p-bob", t("2026-02-28T00:00:00")) is None
    assert r.revocation("p-bob", t("2026-03-01T00:00:00")).reason == (
        "credentials disclosed")
    assert r.revocation("p-bob", t("2030-01-01T00:00:00")) is not None
    assert r.revocation("p-alice", t("2026-06-01T00:00:00")) is None


def test_several_revocation_periods():
    r = registry(revoked=[
        {"id": "p-bob", "since": "2026-03-01T00:00:00Z",
         "until": "2026-03-04T09:00:00Z", "reason": "phished"},
        {"id": "p-bob", "since": "2026-09-15T00:00:00Z",
         "reason": "laptop stolen"}])
    found = {s: r.revocation("p-bob", t(s)) for s in (
        "2026-02-28T23:59:59", "2026-03-02T00:00:00", "2026-03-04T09:00:00",
        "2026-06-01T00:00:00", "2026-09-15T00:00:00", "2027-01-01T00:00:00")}
    assert [x and x.reason for x in found.values()] == [
        None, "phished", None, None, "laptop stolen", "laptop stolen"]


def test_revocation_until_must_follow_since():
    with pytest.raises(PolicyError, match="until must be after since"):
        registry(revoked=[{"id": "p-bob", "since": "2026-03-01T00:00:00Z",
                           "until": "2026-03-01T00:00:00Z", "reason": "x"}])
