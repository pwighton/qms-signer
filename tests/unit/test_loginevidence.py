"""The login evidence object (core/loginevidence.py): its bytes, the strict
parser, and what it must agree with in a signature record."""

import hashlib
import json
from types import SimpleNamespace

import pytest

from qms_signer.core import loginevidence
from qms_signer.core.errors import FormatError

INTENT = json.dumps({"person": "p-bob", "items": [
    {"document": "SOP-002", "blob": "b" * 40, "role": "Approver"},
    {"document": "SOP-003", "blob": "c" * 40, "role": "Approver"}]},
    sort_keys=True, separators=(",", ":"))
REQUEST = {"id": "_abc-1", "sp_entity_id": "qms-signer-saml",
           "acs_url": "http://signer.test/auth/saml/acs"}


def record(**changes):
    values = dict(auth_method="oidc", signer_id="p-bob", document="SOP-002",
                  blob="b" * 40, role="Approver",
                  intent_id=hashlib.sha256(INTENT.encode()).hexdigest())
    return SimpleNamespace(**{**values, **changes})


def test_an_object_is_named_by_its_reply_and_holds_the_exact_texts():
    data = loginevidence.build("oidc", "eyJ.token.sig", INTENT)
    ev = loginevidence.parse(data)
    assert (ev.method, ev.reply, ev.intent, ev.request) == (
        "oidc", "eyJ.token.sig", INTENT, None)
    digest = hashlib.sha256(b"eyJ.token.sig").hexdigest()
    assert ev.tag == f"ev/{digest}"
    assert ev.intent_id == hashlib.sha256(INTENT.encode()).hexdigest()
    assert loginevidence.build("oidc", "eyJ.token.sig", INTENT) == data


def test_a_saml_object_states_the_request_it_answers():
    ev = loginevidence.parse(loginevidence.build(
        "saml", "<Response/>", INTENT, REQUEST))
    assert ev.request == REQUEST
    with pytest.raises(FormatError, match="request"):
        loginevidence.build("saml", "<Response/>", INTENT)
    with pytest.raises(FormatError, match="request"):
        loginevidence.build("saml", "<Response/>", INTENT,
                            {**REQUEST, "extra": "x"})
    with pytest.raises(FormatError, match="no request"):
        loginevidence.build("oidc", "eyJ.token.sig", INTENT, REQUEST)


@pytest.mark.parametrize("doc, error", [
    ("[]", "not a mapping"),
    ("not json", "not JSON"),
    ({"version": 2}, "version"),
    ({"version": True}, "version"),
    ({"method": "forgejo"}, "unknown method"),
    ({"method": 1}, "method"),
    ({"reply": ""}, "reply"),
    ({"intent": "[1]"}, "intent"),
    ({"intent": "{"}, "intent"),
    ({"extra": 1}, "unexpected"),
    ({"reply": None}, "reply"),
])
def test_anything_unexpected_is_refused(doc, error):
    if isinstance(doc, dict):
        doc = json.dumps({"version": 1, "method": "oidc", "reply": "r",
                          "intent": INTENT, **doc})
    with pytest.raises(FormatError, match=error):
        loginevidence.parse(doc.encode())


def test_a_missing_or_repeated_key_is_refused():
    with pytest.raises(FormatError, match="missing"):
        loginevidence.parse(b'{"version": 1, "method": "oidc", "reply": "r"}')
    with pytest.raises(FormatError, match="repeated"):
        loginevidence.parse(
            b'{"version": 1, "method": "oidc", "reply": "r", "reply": "s", '
            b'"intent": "{}"}')


def test_tag_names_take_only_a_sha256():
    with pytest.raises(FormatError):
        loginevidence.tag_name("../../heads/main")


def test_an_object_covers_only_what_its_intent_lists():
    ev = loginevidence.parse(loginevidence.build("oidc", "r", INTENT))
    assert loginevidence.covers(ev, record()) == []
    assert loginevidence.covers(ev, record(document="SOP-003",
                                           blob="c" * 40)) == []
    for changes, error in (
            ({"document": "SOP-004"}, "does not list"),
            ({"blob": "d" * 40}, "does not list"),
            ({"role": "QA Representative"}, "does not list"),
            ({"signer_id": "p-carol"}, "another person"),
            ({"auth_method": "saml"}, "another login method"),
            ({"intent_id": "0" * 64}, "not the one the Intent line names")):
        [wrong] = loginevidence.covers(ev, record(**changes))
        assert error in wrong
