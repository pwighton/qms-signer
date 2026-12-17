"""Signing with the institution login, OIDC (design plan, Step 4 and
*Re-authentication methods*), against a fake provider: the forced login,
the checks on the ID token, the person who logged in, and the evidence."""

import hashlib
import html
import re
import time
from urllib.parse import parse_qs, urlparse

import pytest
from joserfc.jwk import RSAKey

from qms_signer.core import loginevidence
from qms_signer.service import audit, evidence, intents
from qms_signer.service.app import create_app
from qms_signer.service.config import Auth, Oidc

from tests.support.demo import (ISS, SOP_002, controlled_text, dump_yaml,
                                registry_with)
from tests.support.fake_oidc import CLIENT_ID, CLIENT_SECRET, FakeOidc
from tests.support.service import FULL
from tests.integration.test_service_signing import intent_of, login, start

SUB = {name: f"00000000-0000-4000-8000-{n:012d}"
       for n, name in enumerate(["alice", "bob", "carol", "dave",
                                 "mallory"], 1)}


@pytest.fixture
def site(signing_harness):
    h = signing_harness
    h.idp = FakeOidc().start()
    h.cfg.auth = Auth(enabled=["oidc"], oidc=Oidc(
        issuer=ISS, internal_url=h.idp.internal, client_id=CLIENT_ID,
        client_secret=CLIENT_SECRET))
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


def to_provider(h, client, rows=("SOP-002|Approver",), name="bob"):
    """Ticks the rows and clicks Sign; returns the authorization URL the
    service sends the browser to, and the intent ID."""
    r = start(h, client, list(rows))
    intent_id = intent_of(r)
    page = client.get(r.headers["Location"])  # "You are about to sign"
    assert page.status_code == 200
    assert f'href="/intent/{intent_id}/oidc"' in page.get_data(as_text=True)
    r = client.get(f"/intent/{intent_id}/oidc")
    return r.headers["Location"], intent_id


def back_from_provider(client, callback_url):
    u = urlparse(callback_url)
    return client.get(f"{u.path}?{u.query}")


def sign_with(h, name="bob", rows=("SOP-002|Approver",), sub=None, **claims):
    client = login(h, name)
    auth_url, intent_id = to_provider(h, client, rows)
    r = back_from_provider(client, h.idp.login(auth_url, sub or SUB[name],
                                               **claims))
    if r.status_code == 302 and r.headers["Location"].endswith("/apply"):
        r = client.get(r.headers["Location"])
    return client, intent_id, r


# --- the request ------------------------------------------------------------

def test_the_login_request_forces_a_fresh_login_for_this_intent(site):
    client = login(site, "bob")
    auth_url, intent_id = to_provider(site, client)
    u = urlparse(auth_url)
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    assert f"{u.scheme}://{u.netloc}{u.path}" == (
        f"{ISS}/protocol/openid-connect/auth")
    assert (q["prompt"], q["max_age"]) == ("login", "0")
    assert q["nonce"] == intent_id
    assert q["code_challenge_method"] == "S256"
    assert q["client_id"] == CLIENT_ID and q["scope"] == "openid"
    assert q["redirect_uri"] == "http://signer.test/auth/oidc/callback"


def test_a_login_system_the_policy_does_not_name_is_not_offered(site):
    """Its signatures would not count, so the method is left out."""
    from qms_signer.core.policy import parse_policy
    from qms_signer.service.app import available_methods
    from tests.support.demo import POLICY

    def offered(login_systems):
        policy = parse_policy(dump_yaml({**POLICY,
                                         "login_systems": login_systems}))
        return available_methods(site.cfg, policy)
    named = {"method": "oidc", "issuer": ISS, "client_id": CLIENT_ID}
    assert offered([named]) == ["oidc"]
    assert offered([]) == []
    assert offered([{**named, "issuer": "https://elsewhere.test"}]) == []
    assert offered([{**named, "client_id": "another-application"}]) == []


# --- a good login -----------------------------------------------------------

def test_bob_signs_with_the_institution_login(site, confirm_logins):
    h = site
    client, intent_id, r = sign_with(h)
    assert r.headers["Location"].endswith("/receipt"), _text(r)
    tag = h.remote_git("tag", "-l", "sig/*")
    message = h.remote_git("cat-file", "tag", tag)
    assert "\nAuth-Method: oidc\n" in message
    assert f"\nAuth-Subject: iss={ISS}; sub={SUB['bob']}\n" in message
    raw = h.idp.last_token
    digest = hashlib.sha256(raw.encode()).hexdigest()
    assert f"\nAuth-Evidence: sha256:{digest}\n" in message
    # The evidence: the raw ID token and the provider's keys at the time.
    kept = evidence.load(h.cfg.state_dir, "oidc", digest)
    assert kept["reply"] == raw and kept["intent"] == intent_id
    assert kept["jwks"]["keys"][0]["kid"] == "k1"
    path = evidence.path_for(h.cfg.state_dir, "oidc", digest)
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    # The reply and the intent are in the repository too, under ev/<hash>.
    assert h.remote_git("tag", "-l", "ev/*") == f"ev/{digest}"
    ev = loginevidence.parse(
        h.remote_git("cat-file", "blob", f"ev/{digest}").encode())
    assert (ev.method, ev.reply, ev.request) == ("oidc", raw, None)
    assert ev.intent_id == intent_id
    assert f"\nIntent: {intent_id}; batch=1/1\n" in message
    [item] = ev.intent_record()["items"]
    assert (item["document"], item["role"]) == ("SOP-002", "Approver")
    events = [e["event"] for e in audit.entries(h.svc.connect())]
    assert events == ["intent", "reauth.ok", "signature.created"]
    # The signature waits until the confirmer has recorded the key that
    # signed the login system's reply.
    state = h.check(1)
    assert (state.signed, state.waiting, state.state) == (0, 1, "pending")
    assert state.description == (
        "0 of 3 signatures; 1 more waiting for the login system's key to "
        "be confirmed")
    page = _text(client.get(f"/r/{FULL}/pulls/1"))
    assert ("Signed by Bob Jones (you); the signature counts once the login "
            "system's signing key is confirmed") in page
    assert ("counts once the login system's signing key is confirmed"
            in h.fake.bot_comments(1)[-1])
    assert "Bob Jones, waiting" in h.fake.bot_comments(1)[-1]
    [out] = confirm_logins(h)
    assert out.made
    state = h.check(1)
    assert (state.signed, state.waiting) == (1, 0)
    assert "Bob Jones signed SOP-002 as Approver." in h.fake.bot_comments(1)[-1]


def test_the_auth_time_is_the_providers(site):
    h = site
    when = int(time.time()) - 5
    sign_with(h, auth_time=when)
    message = h.remote_git("cat-file", "tag", h.remote_git("tag", "-l",
                                                           "sig/*"))
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(when))
    assert f"\nAuth-Time: {stamp}\n" in message


# --- the wrong person -------------------------------------------------------

def test_someone_elses_login_signs_nothing_and_alerts(site):
    h = site
    client, intent_id, r = sign_with(h, sub=SUB["carol"])
    assert r.status_code == 401
    assert ("The institution login was made by someone else. Nothing was "
            "signed, and this incident has been reported.") in _text(r)
    assert h.remote_git("tag", "-l") == ""
    to, subject, body = h.sent[-1]
    assert to == ["carol@demo.localhost", "security@demo.localhost"]
    assert subject == ("qms-signer: wrong person at a signing login for "
                       "Bob Jones (p-bob)")
    assert body.startswith("While Bob Jones (p-bob) was signing, ")
    # One value per line, so a mail program links each address whole.
    intent = intents.load(h.svc.connect(), intent_id)
    assert body.endswith(
        "Logged in as: Carol Diaz (p-carol)\n"
        f"Login system: {ISS}\n"
        f"Account ID there: {SUB['carol']}\n"
        f"Signer registry: {h.cfg.forgejo_url}/{FULL}/src/commit/"
        f"{intent.record['branch_commit']}/.qms/signers.yaml")
    assert ";" not in body
    assert h.svc.connect().execute(
        "SELECT COUNT(*) FROM failures").fetchone()[0] == 1


def test_five_logins_by_someone_else_lock_signing(site):
    h = site
    for _ in range(5):
        client, intent_id, r = sign_with(h, sub=SUB["carol"])
    assert "signing is locked for you for 30 minutes" in _text(r)
    to, subject, body = h.sent[-1]
    assert subject == "qms-signer: signing locked for Bob Jones (p-bob)"
    assert ("Last failure: a login by someone else\n"
            "Logged in as: Carol Diaz (p-carol)\n") in body
    assert ";" not in body


def test_an_unknown_account_is_the_wrong_person_too(site):
    client, intent_id, r = sign_with(site, sub="ffffffff-0000-4000-8000-0")
    assert "made by someone else" in _text(r)
    assert "Logged in as: an account not in the signer registry" in (
        site.sent[-1][2])


# --- replies that do not check out ------------------------------------------

@pytest.mark.parametrize("override", [
    {"iss": "http://evil.example/realms/demo"},
    {"aud": "another-client"},
    {"aud": [CLIENT_ID, "another"], "azp": "another"},
    {"exp": int(time.time()) - 3600},
    {"nonce": "0" * 64},
    {"iat": int(time.time()) + 3600},
])
def test_bad_claims_are_refused(site, override):
    client, intent_id, r = sign_with(site, **override)
    assert r.status_code == 401
    assert "could not be verified" in _text(r)
    assert site.remote_git("tag", "-l") == ""


# Building the confusion token makes joserfc warn, rightly.
@pytest.mark.filterwarnings("ignore:This key should not be used")
@pytest.mark.parametrize("make", [
    lambda idp, c: idp.mint(c, key=RSAKey.generate_key(
        2048, parameters={"kid": "k1"})),
    lambda idp, c: idp.mint(c, alg="none"),
    lambda idp, c: idp.hs256_with_public_key(c),
], ids=["other key", "alg none", "alg confusion"])
def test_bad_signatures_are_refused(site, make):
    h = site
    client = login(h, "bob")
    auth_url, _ = to_provider(h, client)
    r = back_from_provider(client, h.idp.login(
        auth_url, SUB["bob"], token=lambda claims: make(h.idp, claims)))
    assert r.status_code == 401
    assert "could not be verified" in _text(r)


def test_a_reply_without_auth_time_is_refused(site):
    client, intent_id, r = sign_with(site, auth_time=None)
    assert "did not say when you logged in" in _text(r)
    assert site.svc.connect().execute(
        "SELECT COUNT(*) FROM failures").fetchone()[0] == 0


def test_a_login_from_before_the_intent_is_refused(site):
    client, intent_id, r = sign_with(site,
                                     auth_time=int(time.time()) - 3600)
    assert "did not ask you to log in again" in _text(r)


def test_two_factor_can_be_required(site):
    h = site
    h.cfg.auth.oidc.require_amr_any = ["otp"]
    client, intent_id, r = sign_with(h, amr=["pwd"])
    assert "did not use the second factor" in _text(r)
    client, intent_id, r = sign_with(h, amr=["pwd", "otp"])
    assert r.headers["Location"].endswith("/receipt")


# --- the flow itself --------------------------------------------------------

def test_a_cancelled_login_signs_nothing(site):
    h = site
    client = login(h, "bob")
    auth_url, intent_id = to_provider(h, client)
    state = parse_qs(urlparse(auth_url).query)["state"][0]
    r = client.get(f"/auth/oidc/callback?error=access_denied&state={state}")
    assert "cancelled or refused" in _text(r)
    assert "reauth.fail" in [e["event"] for e in audit.entries(
        h.svc.connect())]


def test_a_callback_is_used_once_and_only_by_its_own_session(site):
    h = site
    bob = login(h, "bob")
    auth_url, intent_id = to_provider(h, bob)
    callback = h.idp.login(auth_url, SUB["bob"])
    dave = login(h, "dave")
    assert "Login expired" in _text(back_from_provider(dave, callback))
    # Dave's attempt used up the state, so Bob's own callback fails too.
    assert "Login expired" in _text(back_from_provider(bob, callback))
    assert h.remote_git("tag", "-l") == ""


def test_the_page_offers_oidc_only_to_people_with_that_identity(site):
    h = site
    reg = registry_with({"p-bob": {"identities": []}})
    h.demo.git("checkout", "-q", "main")
    h.demo.commit_config({".qms/signers.yaml": dump_yaml(reg)},
                         "Bob has no institution login")
    h.publish_main()
    h.push_tags()
    html_page = login(h, "bob").get(f"/r/{FULL}/pulls/1").get_data(
        as_text=True)
    assert 'name="row"' not in html_page
    assert "Signing needs a login method" in " ".join(html_page.split())


# --- enrolment --------------------------------------------------------------

def test_enroll_shows_the_values_for_the_registry(site):
    h = site
    client = login(h, "alice")
    page = _text(client.get("/enroll"))
    assert "Account number 8" in page
    r = client.get("/enroll/oidc")
    q = parse_qs(urlparse(r.headers["Location"]).query)
    assert q["prompt"] == ["login"]
    r = back_from_provider(client, h.idp.login(
        r.headers["Location"], SUB["alice"], name="Alice Smith",
        email="alice@demo.localhost"))
    page = _text(r)
    assert f"Subject {SUB['alice']}" in page
    assert (f'- {{method: oidc, iss: "{ISS}", sub: "{SUB["alice"]}"}}'
            in html.unescape(r.get_data(as_text=True)))


def test_signing_never_redirects_a_form_off_the_site(site):
    """Browsers block a form whose redirects leave the site (the page's
    policy is form-action 'self'), so Sign must land on a page of our own;
    the link to the login system is followed from there."""
    client = login(site, "bob")
    r = start(site, client, ["SOP-002|Approver"])
    assert r.status_code == 303
    assert r.headers["Location"].startswith("/intent/")
    page = client.get(r.headers["Location"])
    assert page.status_code == 200
    text = _text(page)
    assert "You are about to sign" in text
    assert "Approval: \u201cI approve this document for use.\u201d" in text
    assert "form-action 'self'" in page.headers["Content-Security-Policy"]
