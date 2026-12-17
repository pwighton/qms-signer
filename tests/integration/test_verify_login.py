"""The verifier's check of the login behind a signature (core/logincheck.py):
a signature made with the institution login counts only with the login
system's own signed reply in the repository, verified with a key the
confirmer recorded."""

import copy
from datetime import timedelta

import yaml
from joserfc.jwk import RSAKey

from qms_signer.core import loginkeys
from qms_signer.core.tagformat import format_time

from tests.support.demo import (ISS, POLICY, SOP_002, dump_yaml, now)

NO_KEY = ("the login system's reply is not signed by a confirmed key of "
          f"{ISS}")


def sig(demo, **kw):
    """Bob signs SOP-002 as Approver; returns the signature's result."""
    demo.sign(SOP_002, "p-bob", "Approver", **kw)
    [s] = demo.document(SOP_002).signatures
    return s


def unsign(demo):
    for prefix in ("refs/tags/sig/", "refs/tags/ts/"):
        for ref in demo.repo.for_each_ref(prefix):
            demo.repo.run("update-ref", "-d", ref.name)


def check(s, name="login"):
    return next(c for c in s.checks if c["check"] == name)


def test_a_login_verified_with_a_confirmed_key_passes(demo):
    s = sig(demo)
    assert s.valid, s.errors
    assert check(s)["result"] == "pass"
    assert s.login.startswith(f"ID token signed by {ISS}, verified with its "
                              "key ")
    assert "tag loginkey/oidc/" in s.login


def test_without_a_confirmation_the_signature_waits(demo, signer):
    s = sig(demo, confirm=False)
    assert not s.valid and s.errors == [NO_KEY]
    assert s.waiting and check(s)["result"] == "fail"
    # Nobody has signed, as far as the document goes.
    assert not demo.document(SOP_002).rows[1].filled_by
    reply = s.record.auth_evidence.removeprefix("sha256:")
    signer.confirm(demo.repo, s.record.policy_blob, reply)
    [s] = demo.document(SOP_002).signatures
    assert s.valid and not s.waiting


def test_the_administrators_forgery_does_not_count(demo, signer, ssh_key,
                                                   rogue_key):
    """Whoever runs the service holds its key and can write any record,
    reply and intent.  What they cannot do is have the confirmer record a
    key the login system does not publish."""
    own = RSAKey.generate_key(2048, parameters={"kid": "t1"})
    s = sig(demo, login={"key": own}, confirm=False)
    assert not s.valid and s.errors == [NO_KEY]
    reply = s.record.auth_evidence.removeprefix("sha256:")
    # A "confirmation" of their own key, signed with the service's key or
    # with any other key, is not one.
    for key in (ssh_key.path, rogue_key.path):
        tag = signer.confirm(demo.repo, s.record.policy_blob, reply, key=own,
                             confirmer_key=key)
        [s] = demo.document(SOP_002).signatures
        assert not s.valid and s.errors == [NO_KEY]
        demo.repo.run("update-ref", "-d", f"refs/tags/{tag}")
    # The genuine key's confirmation does not help a reply it did not sign.
    signer.confirm(demo.repo, s.record.policy_blob, reply)
    [s] = demo.document(SOP_002).signatures
    assert not s.valid and s.errors == [NO_KEY]


def test_a_confirmation_for_another_login_system_does_not_count(demo, signer):
    s = sig(demo, confirm=False)
    reply = s.record.auth_evidence.removeprefix("sha256:")
    signer.confirm(demo.repo, s.record.policy_blob, reply,
                   issuer="https://elsewhere.test")
    [s] = demo.document(SOP_002).signatures
    assert s.errors == [NO_KEY]


def test_the_policy_a_confirmation_names_is_not_judged(demo, signer):
    """It says what the confirmer went by.  What makes a confirmation is
    the confirmer's signature, so one made under pins since replaced
    (WI-005) still counts."""
    s = sig(demo, confirm=False)
    reply = s.record.auth_evidence.removeprefix("sha256:")
    signer.confirm(demo.repo, "0" * 40, reply)
    [s] = demo.document(SOP_002).signatures
    assert s.valid


def test_the_reply_must_be_in_the_repository(demo):
    s = sig(demo)
    reply = s.record.auth_evidence.removeprefix("sha256:")
    demo.repo.run("update-ref", "-d", f"refs/tags/ev/{reply}")
    [s] = demo.document(SOP_002).signatures
    assert s.errors == [f"ev/{reply} is not in the repository"]
    assert not s.waiting


def test_the_reply_must_be_for_this_signing(demo):
    for kw, error in (
            ({"intent": {"items": []}},
             "the login evidence: its intent does not list this document, "
             "content and role"),
            ({"intent": {"person": "p-carol"}},
             "the login evidence: its intent names another person than "
             "Signer-Id"),
            ({"login": {"claims": {"nonce": "0" * 64}}},
             "the reply's nonce is not the intent"),
            ({"login": {"claims": {"aud": "another-service", "azp": None}}},
             "the reply was not made out to qms-signer-oidc"),
            ({"login": {"claims": {"sub": "someone-else"}}},
             "the reply names another person than Auth-Subject"),
            ({"overrides": {"intent_id": "6f0d1a2b"}},
             "the login evidence: its intent is not the one the Intent line "
             "names")):
        unsign(demo)
        s = sig(demo, **kw)
        assert not s.valid and error in s.errors, (kw, s.errors)
        assert not s.waiting


def test_the_login_lies_between_the_request_and_the_timestamp(demo):
    t = now()
    late = format_time(t + timedelta(minutes=10))
    s = sig(demo, intent={"created": late})
    assert s.errors == ["the login was made before the signing was "
                        f"requested ({late})"]
    unsign(demo)
    future = t + timedelta(minutes=10)
    s = sig(demo, login={"claims": {"auth_time": int(future.timestamp())}},
            overrides={"auth_time": future})
    assert s.errors == ["the login was made after the signature was "
                        "timestamped"]
    unsign(demo)
    # The record cannot state another time than the reply.
    s = sig(demo, overrides={"auth_time": t - timedelta(seconds=11)})
    assert s.errors == ["the reply's login time differs from Auth-Time"]


def test_the_policy_must_name_the_login_system(make_demo):
    policy = copy.deepcopy(POLICY)
    policy["login_systems"] = [ls for ls in policy["login_systems"]
                               if ls["method"] != "oidc"]
    demo = make_demo(policy=policy)
    s = sig(demo)
    assert s.errors == ["the policy named does not name the OIDC login "
                        f"system {ISS!r}"]


def test_a_forgejo_password_signature_has_no_login_to_check(demo):
    s = sig(demo, overrides={"auth_method": "forgejo",
                             "auth_subject": "user_id=9",
                             "auth_evidence": "none; otp_supplied=yes"})
    assert s.valid, s.errors
    c = check(s)
    assert c["result"] == "not checked"
    assert c["details"] == ["Forgejo password: there is no login system's "
                            "reply to check"]


def test_a_change_to_the_qms_files_needs_confirmed_logins_too(demo, signer):
    policy = yaml.safe_load((demo.path / ".qms/policy.yaml").read_text())
    policy["max_tsa_skew_s"] = 90
    before = demo.head
    demo.commit({".qms/policy.yaml": dump_yaml(policy)}, "Skew")
    name = demo.sign(".qms/policy.yaml", "p-carol", "QA Representative",
                     config_rev=before, confirm=False)
    [event] = demo.chain().events
    assert not event.accepted
    tag = demo.repo.run("cat-file", "tag", f"refs/tags/{name.sig}").decode()
    reply = tag.split("Auth-Evidence: sha256:")[1][:64]
    signer.confirm(demo.repo, demo.blob(".qms/policy.yaml", before), reply)
    [event] = demo.chain().events
    assert event.accepted


def test_a_key_confirmed_under_an_earlier_policy_still_counts(demo):
    """The confirmation names the policy in force when it was made; later
    changes to the policy, each signed in its turn, do not undo it."""
    policy = yaml.safe_load((demo.path / ".qms/policy.yaml").read_text())
    for skew in (90, 100, 110):
        policy["max_tsa_skew_s"] = skew
        demo.commit_config({".qms/policy.yaml": dump_yaml(policy)},
                           f"Skew {skew}")
    assert [e.accepted for e in demo.chain().events] == [True] * 3
    [tag] = [r.name for r in demo.repo.for_each_ref(loginkeys.PREFIX)]
    s = sig(demo)
    assert s.valid and tag.removeprefix("refs/tags/") in s.login
