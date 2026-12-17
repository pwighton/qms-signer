"""The trust chain for the .qms/ files, from the genesis pins."""

import yaml

from qms_signer.core.sshsig import fingerprint
from qms_signer.core.trust import Pins, build_chain
from tests.support.demo import (POLICY, SOP_002, TestSigner, dump_yaml,
                                registry_with)

REGISTRY = ".qms/signers.yaml"
EVE = {
    "id": "p-eve", "legal_name": "Eve Park", "email": "eve@demo.localhost",
    "forge": {"user_id": 13, "username": "eve"},
    "identities": [{"method": "oidc",
                    "iss": "http://keycloak.localhost:8080/realms/demo",
                    "sub": "00000000-0000-4000-8000-000000000006"}],
    "roles": [{"role": "QA Representative", "kinds": ["sop", "qms-config"]}],
    "valid_from": "2026-01-01T00:00:00Z",
}


def registry(eve=True, carol_roles=None):
    """The demo registry, with Eve as a second QA Representative, and
    optionally Carol's roles replaced."""
    reg = registry_with({} if carol_roles is None
                        else {"p-carol": {"roles": carol_roles}})
    if eve:
        reg["people"].append(EVE)
    return dump_yaml(reg)


def with_eve():
    return registry()


def test_genesis_only(demo):
    chain = demo.chain()
    assert chain.errors == [] and chain.events == []
    assert chain.current == demo.pins.blobs


def test_genesis_pins_must_match_the_genesis_commit(demo):
    bad = Pins(demo.pins.genesis_commit,
               {**demo.pins.blobs, REGISTRY: "0" * 40})
    chain = build_chain(demo.repo, "HEAD", bad)
    assert "do not match" in chain.errors[0]
    assert not demo.verify(trust=chain).ok


def test_genesis_must_be_on_the_first_parent_history(demo):
    demo.git("checkout", "-q", "--orphan", "other")
    demo.commit({"README.md": "other history\n"}, "Unrelated")
    chain = build_chain(demo.repo, "other", demo.pins)
    assert "not on the first-parent history" in chain.errors[0]


def test_a_signed_change_is_believed(demo):
    demo.commit_config({REGISTRY: with_eve()}, "Enrol Eve")
    chain = demo.chain()
    (event,) = chain.events
    assert event.accepted and "p-carol (QA Representative)" in event.reason
    assert chain.current[REGISTRY] == demo.blob(REGISTRY)
    # Eve can now sign, and signatures made under the old registry count.
    demo.sign(SOP_002, "p-alice", "Author")
    demo.sign(SOP_002, "p-bob", "Approver")
    demo.sign(SOP_002, "p-eve", "QA Representative")
    assert demo.document(SOP_002).signed
    assert demo.verify().errors == []


def test_an_unsigned_change_is_not_believed(demo):
    demo.commit({REGISTRY: with_eve()}, "Enrol Eve, unsigned")
    chain = demo.chain()
    (event,) = chain.events
    assert not event.accepted
    assert chain.current[REGISTRY] == demo.pins.blobs[REGISTRY]
    result = demo.verify()
    assert any("is not trusted; version" in e for e in result.errors)
    # The service would sign under the registry in force, without Eve.
    assert "p-eve" not in demo.registry().people


def test_reverting_an_unsigned_change_clears_the_error(demo):
    original = (demo.path / REGISTRY).read_bytes()
    demo.commit({REGISTRY: with_eve()}, "Enrol Eve, unsigned")
    demo.commit({REGISTRY: original}, "Revert")
    chain = demo.chain()
    assert [e.accepted for e in chain.events] == [False]  # still reported
    assert demo.verify().errors == []


def test_an_unsigned_revert_to_an_older_version_is_not_believed(demo):
    # Version A (Carol and Eve are QA) is signed and believed; version B
    # removes Carol's roles, signed by Eve.  Reverting to A without new
    # signatures would give Carol her roles back: A's own signatures name
    # the genesis registry, which is no longer in force, so they do not
    # count for the revert.
    demo.commit_config({REGISTRY: registry()}, "Enrol Eve")
    version_a = demo.blob(REGISTRY)
    demo.commit_config({REGISTRY: registry(carol_roles=[])},
                       "Carol leaves QA",
                       signers=(("p-eve", "QA Representative"),))
    assert all(e.accepted for e in demo.chain().events)
    demo.commit({REGISTRY: registry()}, "Revert to version A")
    assert demo.blob(REGISTRY) == version_a
    chain = demo.chain()
    assert [e.accepted for e in chain.events] == [True, True, False]
    assert chain.current[REGISTRY] != version_a
    assert chain.current[REGISTRY] == demo.blob(REGISTRY, "HEAD~1")


def test_signed_under_an_older_configuration(demo):
    # Carol signs a change while another change is merged first.
    before = demo.head
    demo.commit_config({REGISTRY: with_eve()}, "Enrol Eve")
    policy = yaml.safe_load((demo.path / ".qms/policy.yaml").read_text())
    policy["max_tsa_skew_s"] = 60
    demo.commit({".qms/policy.yaml": dump_yaml(policy)}, "Tighter skew")
    demo.sign(".qms/policy.yaml", "p-carol", "QA Representative",
              config_rev=before)
    event = demo.chain().events[-1]
    assert event.path == ".qms/policy.yaml" and not event.accepted
    assert any("not trusted" in e for s in event.signatures for e in s.errors)


def test_only_the_roles_the_policy_names_can_approve_a_change(demo):
    demo.commit_config({REGISTRY: with_eve()}, "Enrol Eve",
                       signers=(("p-bob", "Approver"),))
    (event,) = demo.chain().events
    assert not event.accepted


def test_a_signed_change_that_leaves_the_configuration_unusable(demo):
    policy = dict(POLICY)
    policy["min_roles"] = {k: v for k, v in POLICY["min_roles"].items()
                           if k != "qms-config"}
    demo.commit_config({".qms/policy.yaml": dump_yaml(policy)},
                       "Drop qms-config roles")
    (event,) = demo.chain().events
    assert not event.accepted and "unusable" in event.reason


def test_two_files_changed_together(demo):
    policy = yaml.safe_load((demo.path / ".qms/policy.yaml").read_text())
    policy["max_tsa_skew_s"] = 60
    demo.commit_config({REGISTRY: with_eve(),
                        ".qms/policy.yaml": dump_yaml(policy)}, "Both")
    assert [e.accepted for e in demo.chain().events] == [True, True]


def test_a_deleted_file_is_not_believed(demo):
    demo.git("rm", "-q", ".qms/tsa-roots.pem")
    demo.git("commit", "-q", "-m", "Delete the TSA roots")
    (event,) = demo.chain().events
    assert not event.accepted and event.blob is None
    assert any("tsa-roots.pem at this commit (missing)" in e
               for e in demo.verify().errors)


def test_key_rotation(demo, ssh_key, rogue_key, local_tsa):
    # The new key is added by a change signed with the old key.
    allowed = ssh_key.allowed_signers + (
        f'qms-signing-service namespaces="git",valid-after='
        f'"20260101000000Z" {rogue_key.public}\n').encode()
    demo.commit_config({".qms/allowed_signers": allowed}, "Add a new key")
    assert demo.chain().events[0].accepted
    new_signer = TestSigner(rogue_key.path, local_tsa.url, ssh_key.confirmer)
    demo.sign(SOP_002, "p-alice", "Author", signer=new_signer)
    demo.sign(SOP_002, "p-bob", "Approver")  # the old key, still allowed
    demo.sign(SOP_002, "p-carol", "QA Representative", signer=new_signer)
    doc = demo.document(SOP_002)
    assert doc.signed, [s.errors for s in doc.signatures]
    assert {s.key_fingerprint for s in doc.signatures} == {
        fingerprint(ssh_key.path.with_suffix(".pub")),
        fingerprint(rogue_key.path.with_suffix(".pub"))}
