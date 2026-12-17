"""Signing with the institution login, SAML (design plan, Step 4 and
*Re-authentication methods*), against pysaml2's own identity provider: the
forced login, the Response arriving without the session cookie, the
checks on it, the person who logged in, and the evidence."""

import base64
import hashlib
import html
import re
import time
import zlib
from urllib.parse import parse_qs, urlparse

import pytest

from qms_signer.core import loginevidence
from qms_signer.service import audit, evidence, intents
from qms_signer.service.app import create_app
from qms_signer.service.auth.base import AuthFailure
from qms_signer.service.config import Auth, Saml

from tests.support.demo import ISS, SOP_002, controlled_text, dump_yaml
from tests.support.demo import registry_with
from tests.support.service import BASE_URL, FULL
from tests.integration.test_service_signing import intent_of, login, start

pytest.importorskip("saml2", reason="needs the saml extra")
from tests.support.fake_saml import (  # noqa: E402
    ATTRIBUTE, OTHER_SP, SP_ENTITY_ID, TRANSIENT, FakeSaml, xmlsec_binary)

XMLSEC = xmlsec_binary()
pytestmark = pytest.mark.skipif(XMLSEC is None, reason="needs xmlsec1")

VALUE = {name: f"00000000-0000-4000-8000-{n:012d}"
         for n, name in enumerate(["alice", "bob", "carol", "dave",
                                   "mallory"], 1)}


@pytest.fixture
def site(signing_harness, tmp_path):
    h = signing_harness
    h.idp = FakeSaml(tmp_path, f"{BASE_URL}/auth/saml/acs", XMLSEC).start()
    h.cfg.auth = Auth(enabled=["saml"], saml=Saml(
        sp_entity_id=SP_ENTITY_ID, idp_entity_id=ISS,
        idp_metadata_url=h.idp.metadata_url, subject_attribute=ATTRIBUTE,
        xmlsec_binary=XMLSEC))
    h.branch("topic1")
    h.demo.commit({SOP_002: controlled_text(SOP_002)}, "Add SOP-002")
    h.open_pull(1, title="SOP-002")
    h.app = create_app(h.cfg, h.svc)
    h.app.config["TESTING"] = True
    yield h
    h.idp.stop()


def _text(reply):
    return html.unescape(" ".join(
        re.sub(r"<[^>]+>", " ", reply.get_data(as_text=True)).split()))


def to_provider(h, client, rows=("SOP-002|Approver",)):
    """Ticks the rows and clicks Sign, then the SAML button; returns the
    URL the service sends the browser to, and the intent ID."""
    r = start(h, client, list(rows))
    intent_id = intent_of(r)
    page = client.get(r.headers["Location"])  # "You are about to sign"
    assert f'href="/intent/{intent_id}/saml"' in page.get_data(as_text=True)
    r = client.get(f"/intent/{intent_id}/saml")
    assert r.status_code == 302
    return r.headers["Location"], intent_id


def post_response(h, response):
    """The provider's page posting the Response: cross-site, so without the
    session cookie."""
    return h.app.test_client().post("/auth/saml/acs",
                                    data={"SAMLResponse": response})


def back_from_provider(h, client, response):
    """The Response posted, then the browser following on, with its
    session, to the finishing step and (if accepted) to the signing."""
    r = post_response(h, response)
    if r.status_code != 303:
        return r
    r = client.get(r.headers["Location"])
    if r.status_code == 302 and r.headers["Location"].endswith("/apply"):
        r = client.get(r.headers["Location"])
    return r


def sign_with(h, name="bob", value=None, **options):
    client = login(h, name)
    location, intent_id = to_provider(h, client)
    response = h.idp.login(location, value or VALUE[name], **options)
    return client, intent_id, back_from_provider(h, client, response)


def failures(h):
    return h.svc.connect().execute(
        "SELECT COUNT(*) FROM failures").fetchone()[0]


# --- the request ------------------------------------------------------------

def test_the_request_forces_a_fresh_login_for_this_intent(site):
    location, intent_id = to_provider(site, login(site, "bob"))
    assert location.startswith(f"{ISS}/protocol/saml?SAMLRequest=")
    req = site.idp.request(location)
    assert req.force_authn == "true"
    assert req.id.startswith(f"_{intent_id}-")
    assert req.issuer.text == SP_ENTITY_ID
    xml = zlib.decompress(base64.b64decode(parse_qs(urlparse(
        location).query)["SAMLRequest"][0]), -15).decode()
    assert 'ForceAuthn="true"' in xml


# --- a signing --------------------------------------------------------------

def test_bob_signs_with_saml(site):
    h = site
    instant = int(time.time()) - 3
    client, intent_id, r = sign_with(h, instant=instant)
    assert r.status_code == 302 and r.headers["Location"].endswith("/receipt")
    tag = h.remote_git("tag", "-l", "sig/*")
    message = h.remote_git("cat-file", "tag", tag)
    assert "\nAuth-Method: saml\n" in message
    assert (f"\nAuth-Subject: issuer={ISS}; attribute={ATTRIBUTE}; "
            f"value={VALUE['bob']}\n") in message
    assert "\nAuth-Time: " + time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(instant)) + "\n" in message
    # The evidence: the Response itself, named by its SHA-256, with the
    # provider's metadata (and so its certificate) as used.
    digest = re.search(r"\nAuth-Evidence: sha256:([0-9a-f]{64})\n",
                       message)[1]
    stored = evidence.load(h.cfg.state_dir, "saml", digest)
    assert hashlib.sha256(stored["reply"].encode()).hexdigest() == digest
    assert stored["idp_metadata"] == h.idp.metadata
    assert stored["intent"] == intent_id
    assert stored["request_id"].startswith(f"_{intent_id}-")
    # The Response and the intent are in the repository too, with what is
    # needed to check the Response against its request.
    ev = loginevidence.parse(
        h.remote_git("cat-file", "blob", f"ev/{digest}").encode())
    assert (ev.method, ev.reply) == ("saml", stored["reply"])
    assert ev.intent_id == intent_id
    assert ev.request == {"id": stored["request_id"],
                          "sp_entity_id": SP_ENTITY_ID,
                          "acs_url": "http://signer.test/auth/saml/acs"}
    events = [e["event"] for e in audit.entries(h.svc.connect())]
    assert events == ["intent", "reauth.ok", "signature.created"]


def test_the_response_needs_no_cookie_and_sets_none(site):
    h = site
    client = login(h, "bob")
    location, intent_id = to_provider(h, client)
    r = post_response(h, h.idp.login(location, VALUE["bob"]))
    assert r.status_code == 303
    assert r.headers["Location"].startswith("/auth/saml/finish/_")
    # The browser's session cookie must survive the cross-site POST.
    assert "Set-Cookie" not in r.headers
    # Following on without a session leads to a login first.
    r2 = h.app.test_client().get(r.headers["Location"])
    assert r2.status_code == 302 and "/login" in r2.headers["Location"]


# --- the wrong person -------------------------------------------------------

def test_someone_elses_login_signs_nothing_and_alerts(site):
    h = site
    client, intent_id, r = sign_with(h, value=VALUE["carol"])
    assert r.status_code == 401
    assert ("The institution login was made by someone else. Nothing was "
            "signed, and this incident has been reported.") in _text(r)
    assert h.remote_git("tag", "-l") == ""
    to, subject, body = h.sent[-1]
    assert subject == ("qms-signer: wrong person at a signing login for "
                       "Bob Jones (p-bob)")
    assert ("Logged in as: Carol Diaz (p-carol)\n"
            f"Login system: {ISS}\n"
            f"Account ID there: {VALUE['carol']}\n") in body
    assert failures(h) == 1


# --- replies that do not check out ------------------------------------------

@pytest.mark.parametrize("options, reason", [
    ({"sign": False}, "SignatureError"),
    ({"impostor": True}, "SignatureError"),
    ({"audience": OTHER_SP}, "audience"),
], ids=["unsigned", "another key", "another service"])
def test_bad_replies_are_refused(site, options, reason):
    client, intent_id, r = sign_with(site, **options)
    assert r.status_code == 401
    assert "could not be verified" in _text(r)
    assert site.remote_git("tag", "-l") == ""
    fail = [e for e in audit.entries(site.svc.connect())
            if e["event"] == "reauth.fail"][-1]
    assert reason.lower() in fail["data"]["reason"].lower()


def test_a_login_from_before_the_intent_is_refused(site):
    client, intent_id, r = sign_with(site, instant=time.time() - 3600)
    assert "did not ask you to log in again" in _text(r)
    assert failures(site) == 0


def test_a_cancelled_login_signs_nothing(site):
    client, intent_id, r = sign_with(site, error=True)
    assert "cancelled or refused" in _text(r)
    assert failures(site) == 0
    assert site.remote_git("tag", "-l") == ""


def test_two_factor_can_be_required(site):
    h = site
    otp = "urn:example:mfa"
    h.cfg.auth.saml.require_authn_context = [otp]
    client, intent_id, r = sign_with(h)
    assert "did not use the second factor" in _text(r)
    client, intent_id, r = sign_with(h, class_ref=otp)
    assert r.headers["Location"].endswith("/receipt")


def test_a_persistent_nameid_can_be_the_subject(site):
    h = site
    h.cfg.auth.saml.subject_attribute = None
    reg = registry_with({"p-bob": {"identities": [
        {"method": "saml", "issuer": ISS, "nameid": "G-BOB"}]}})
    h.demo.git("checkout", "-q", "main")
    h.demo.commit_config({".qms/signers.yaml": dump_yaml(reg)},
                         "Bob by NameID")
    h.publish_main()
    h.push_tags()
    client, intent_id, r = sign_with(h, nameid="G-BOB",
                                     nameid_format=TRANSIENT)
    assert "did not say who you are" in _text(r)
    client, intent_id, r = sign_with(h, nameid="G-BOB")
    assert r.headers["Location"].endswith("/receipt")


# --- the flow itself --------------------------------------------------------

def test_unsolicited_and_unknown_replies_are_refused(site):
    h = site
    client = login(h, "bob")
    location, intent_id = to_provider(h, client)
    for reply_to in ("", "_not-a-request-of-ours"):
        r = post_response(h, h.idp.login(location, VALUE["bob"],
                                         in_response_to=reply_to))
        assert r.status_code == 400 and "Login expired" in _text(r)
    assert post_response(h, "not base64 XML").status_code == 400


def test_a_response_is_used_once_and_only_by_its_own_session(site):
    h = site
    bob = login(h, "bob")
    location, intent_id = to_provider(h, bob)
    response = h.idp.login(location, VALUE["bob"])
    finish = post_response(h, response).headers["Location"]
    # Posting it again is refused: the request holds one Response.
    assert post_response(h, response).status_code == 400
    dave = login(h, "dave")
    assert "Login expired" in _text(dave.get(finish))
    # Dave's attempt used up the request, so Bob's own finish fails too.
    assert "Login expired" in _text(bob.get(finish))
    assert post_response(h, response).status_code == 400
    assert h.remote_git("tag", "-l") == ""


def test_an_assertion_is_accepted_once(site):
    from qms_signer.service.auth import saml
    h = site
    client = login(h, "bob")
    location, intent_id = to_provider(h, client)
    req = h.idp.request(location)
    with h.app.app_context():
        resp = h.app.extensions["qms"].saml_provider.parse(
            h.idp.login(location, VALUE["bob"]), req.id)
    conn = h.svc.connect()
    saml.first_use(conn, resp)
    with pytest.raises(AuthFailure, match="used already"):
        saml.first_use(conn, resp)


def test_the_page_offers_saml_only_to_people_with_that_identity(site):
    h = site
    reg = registry_with({"p-bob": {"identities": []}})
    h.demo.git("checkout", "-q", "main")
    h.demo.commit_config({".qms/signers.yaml": dump_yaml(reg)},
                         "Bob has no institution login")
    h.publish_main()
    h.push_tags()
    page = login(h, "bob").get(f"/r/{FULL}/pulls/1").get_data(as_text=True)
    assert 'name="row"' not in page


def test_the_service_publishes_its_metadata(site):
    """Central IT can register qms-signer from its metadata: an identity
    provider importing it learns where to post Responses."""
    from saml2.config import IdPConfig
    r = site.app.test_client().get("/auth/saml/metadata")  # no login
    assert r.status_code == 200
    assert r.content_type == "application/samlmetadata+xml"
    xml = r.get_data(as_text=True)
    assert 'WantAssertionsSigned="true"' in xml
    assert 'AuthnRequestsSigned="false"' in xml
    assert f'Name="{ATTRIBUTE}"' in xml and "SigningMethod" not in xml
    idp = IdPConfig().load({
        "entityid": ISS, "xmlsec_binary": XMLSEC,
        "metadata": {"inline": [xml]},
        "service": {"idp": {"endpoints": {"single_sign_on_service": [
            (f"{ISS}/sso",
             "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect")]}}}})
    acs = idp.metadata.assertion_consumer_service(SP_ENTITY_ID)
    assert [(a["binding"], a["location"]) for a in acs] == [(
        "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
        f"{BASE_URL}/auth/saml/acs")]


# --- enrolment --------------------------------------------------------------

def test_enroll_shows_the_saml_values_for_the_registry(site):
    h = site
    client = login(h, "alice")
    assert "identity (SAML)" in _text(client.get("/enroll"))
    location = client.get("/enroll/saml").headers["Location"]
    assert h.idp.request(location).force_authn == "true"
    r = back_from_provider(h, client, h.idp.login(location, VALUE["alice"],
                                                  nameid="G-ALICE"))
    page = html.unescape(r.get_data(as_text=True))
    assert f"<code>{VALUE['alice']}</code>" in page
    assert (f'- {{method: saml, issuer: "{ISS}", attribute: {ATTRIBUTE}, '
            f'value: "{VALUE["alice"]}"}}') in page


def test_the_stored_response_checks_out_in_the_audit_pack(
        site, confirm_logins):
    from qms_signer.service import audit_pack
    h = site
    sign_with(h)
    state = h.check(1)
    assert (state.signed, state.waiting) == (0, 1)
    [out] = confirm_logins(h)
    assert out.tag.startswith("loginkey/saml/")
    state = h.check(1)
    assert (state.signed, state.waiting) == (1, 0)
    pack = audit_pack.build(h.svc, h.svc.connect(), FULL,
                            audit_pack.Selection(doc="SOP-002"), [])
    [s] = pack.signatures
    status, detail = s.evidence
    assert status == "OK", detail
    assert "Response signed by" in detail
