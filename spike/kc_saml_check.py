"""Phase 0, item 5: Keycloak SAML ForceAuthn gives a fresh AuthnInstant.

Usage: kc_saml_check.py <internal base> <xmlsec1 path>

Uses pysaml2 as the service provider (as qms-signer will) and httpx as the
browser.
"""

import calendar
import sys
import time
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup
from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT
from saml2.client import Saml2Client
from saml2.config import SPConfig
from saml2.time_util import str_to_time

from kc_oidc_check import browser_client, report
import kc_oidc_check

SP = "http://localhost:8000/auth/saml/metadata"
ACS = "http://localhost:8000/auth/saml/acs"
ALICE_ID = "0a11ce00-0000-4000-8000-000000000001"


def make_client(internal, xmlsec):
    idp_xml = requests.get(
        f"{internal}/realms/demo/protocol/saml/descriptor", timeout=10
    ).text
    conf = {
        "entityid": SP,
        "xmlsec_binary": xmlsec,
        "metadata": {"inline": [idp_xml]},
        "allow_unknown_attributes": True,
        "service": {"sp": {
            "endpoints": {
                "assertion_consumer_service": [(ACS, BINDING_HTTP_POST)],
            },
            "allow_unsolicited": False,
            "authn_requests_signed": False,
            "want_assertions_signed": True,
            "want_response_signed": False,
        }},
    }
    client = Saml2Client(config=SPConfig().load(conf))
    idp = next(iter(client.metadata.identity_providers()))
    return client, idp


def login(client, idp, browser, username, password, force):
    """Returns (form_shown, saml_response, request id, error)."""
    kwargs = {"force_authn": "true"} if force else {}
    reqid, info = client.prepare_for_authenticate(
        entityid=idp, relay_state="rs", binding=BINDING_HTTP_REDIRECT,
        **kwargs)
    location = dict(info["headers"])["Location"]
    r = browser.get(location)
    form_shown = False
    page = BeautifulSoup(r.text, "html.parser")
    login_form = page.find("form", id="kc-form-login")
    if login_form is not None:
        form_shown = True
        r = browser.post(urljoin(str(r.url), login_form["action"]),
                         data={"username": username, "password": password,
                               "credentialId": ""})
        page = BeautifulSoup(r.text, "html.parser")
    field = page.find("input", attrs={"name": "SAMLResponse"})
    if field is None:
        return form_shown, None, reqid, f"HTTP {r.status_code}"
    return form_shown, field["value"], reqid, ""


def instant(resp):
    info = resp.authn_info()
    return calendar.timegm(str_to_time(info[0][2])) if info else None


def main():
    internal, xmlsec = sys.argv[1:3]
    client, idp = make_client(internal, xmlsec)
    report(idp.startswith("http://keycloak.localhost:8080"),
           "IdP entity ID uses the public name", idp)
    browser = browser_client()

    t1 = int(time.time())
    shown, saml, reqid, err = login(client, idp, browser, "alice",
                                    "alice-demo", force=False)
    resp = saml and client.parse_authn_request_response(
        saml, BINDING_HTTP_POST, outstanding={reqid: "/"})
    i1 = resp and instant(resp)
    report(shown and resp is not None and i1 >= t1 - 1,
           "first SAML login shows the form; fresh AuthnInstant", err)
    ava = resp.get_identity() if resp else {}
    report(ava.get("kc_user_id") == [ALICE_ID],
           "kc_user_id attribute carries the fixed user ID",
           str(ava.get("kc_user_id")))
    nameid1 = resp and resp.name_id
    report(nameid1 is not None, "NameID",
           f"format={nameid1 and nameid1.format} value={nameid1 and nameid1.text}")

    # A replayed response: pysaml2 itself does not refuse it.
    try:
        again = client.parse_authn_request_response(
            saml, BINDING_HTTP_POST, outstanding={reqid: "/"})
        replay = "accepted" if again is not None else "None"
    except Exception as e:  # noqa: BLE001
        replay = f"refused: {type(e).__name__}"
    report(True, "pysaml2 on a replayed response (we need our own cache)",
           replay)

    time.sleep(3)
    shown, saml, reqid, err = login(client, idp, browser, "alice",
                                    "alice-demo", force=False)
    resp = saml and client.parse_authn_request_response(
        saml, BINDING_HTTP_POST, outstanding={reqid: "/"})
    report(not shown and resp is not None and instant(resp) == i1,
           "without ForceAuthn, SSO answers silently with the old instant",
           err or f"instant={resp and instant(resp)} i1={i1}")

    time.sleep(2)
    t3 = int(time.time())
    shown, saml, reqid, err = login(client, idp, browser, "alice",
                                    "alice-demo", force=True)
    resp = saml and client.parse_authn_request_response(
        saml, BINDING_HTTP_POST, outstanding={reqid: "/"})
    i3 = resp and instant(resp)
    report(shown and resp is not None and i3 >= t3,
           "ForceAuthn shows the form and gives a fresh AuthnInstant",
           err or f"instant={i3} t3={t3}")
    report(resp is not None and resp.name_id.text == nameid1.text,
           "persistent NameID is stable across logins")
    return kc_oidc_check.failures


if __name__ == "__main__":
    sys.exit(main())
