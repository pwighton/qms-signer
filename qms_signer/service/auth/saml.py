"""Institution login by SAML (design plan, *Re-authentication methods*).

The AuthnRequest forces a fresh login (`ForceAuthn`), and its ID is the
intent's ID plus a random part.  The identity provider's signed Response
names the request it answers (`InResponseTo`), so it says, in effect, "this
person logged in for this intent", and cannot be used for any other
signing.  pysaml2 checks the Response: the signature on the assertion,
against the provider's metadata; the audience; the validity window.  It
keeps no record of requests in progress and accepts a replayed Response,
so this module keeps both:
- each request in progress (`saml_requests`), used once;
- each assertion accepted (`saml_seen`), never accepted again.

The Response arrives as a cross-site POST from the provider's page, which
does not carry the session cookie (SameSite=Lax).  The assertion consumer
service therefore only holds the Response against the request it names,
and sends the browser on, with a GET that does carry the cookie, to the
finishing step.  There the Response is checked, for the person logged in.

`AuthnInstant` should be the time the person logged in.  Some providers
report the time of their reply instead (Keycloak 26 does, even after a
silent single sign-on), so the check that it is recent is necessary but not
sufficient: that the provider really asked for the password is established
by validation (docs/login-system-requirements.md).
"""

import base64
import calendar
import secrets
import sqlite3
import time

import requests
from defusedxml import ElementTree
from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT
from saml2.client import Saml2Client
from saml2.config import SPConfig
from saml2.metadata import entity_descriptor
from saml2.response import StatusError
from saml2.saml import NAMEID_FORMAT_PERSISTENT, NAME_FORMAT_BASIC
from saml2.time_util import str_to_time

from .base import AuthFailure

METHOD = "saml"
FLOW_TTL_S = 600
LEEWAY_S = 60
MAX_RESPONSE = 256 * 1024
RESPONSE_TAG = "{urn:oasis:names:tc:SAML:2.0:protocol}Response"
UNVERIFIED = "The institution login's reply could not be verified."


def make_client(sp_entity_id, acs_url, metadata, idp_entity_id,
                xmlsec_binary=None, time_diff=LEEWAY_S):
    """pysaml2 set up as this service, trusting the provider described by
    `metadata`.  A large `time_diff` lets a stored Response be checked long
    after it expired (the audit pack)."""
    conf = {
        "entityid": sp_entity_id,
        "metadata": {"inline": [metadata]},
        "allow_unknown_attributes": True,
        "accepted_time_diff": time_diff,
        "service": {"sp": {
            "endpoints": {"assertion_consumer_service": [
                (acs_url, BINDING_HTTP_POST)]},
            "allow_unsolicited": False,
            "authn_requests_signed": False,
            "want_assertions_signed": True,
            "want_response_signed": False,
        }},
    }
    if xmlsec_binary:
        conf["xmlsec_binary"] = xmlsec_binary
    try:
        client = Saml2Client(config=SPConfig().load(conf))
    except Exception as e:  # pysaml2 has no single error type for this
        raise AuthFailure("The institution login is misconfigured.",
                          f"SAML metadata unusable: {e}",
                          counts=False) from None
    if idp_entity_id not in client.metadata.identity_providers():
        raise AuthFailure("The institution login is misconfigured.",
                          f"the SAML metadata does not describe "
                          f"{idp_entity_id}", counts=False)
    return client


class Provider:
    """The identity provider's metadata, and pysaml2 set up as this
    service."""

    def __init__(self, cfg, acs_url, timeout=15):
        self.cfg = cfg
        self.acs_url = acs_url
        self.timeout = timeout
        self._meta = None
        self._meta_at = 0
        self._client = None

    def metadata(self):
        """The provider's metadata as fetched (kept with the evidence, since
        it holds the signing certificate)."""
        if self._meta is None or time.time() - self._meta_at > 600:
            try:
                r = requests.get(self.cfg.idp_metadata_url,
                                 timeout=self.timeout)
                r.raise_for_status()
            except requests.RequestException as e:
                raise AuthFailure("The institution login could not be "
                                  "reached.  Please try again shortly.",
                                  f"SAML metadata: {e}",
                                  counts=False) from None
            self._client = self._make_client(r.text)
            self._meta, self._meta_at = r.text, time.time()
        return self._meta

    def client(self):
        self.metadata()
        return self._client

    def _make_client(self, metadata):
        return make_client(self.cfg.sp_entity_id, self.acs_url, metadata,
                           self.cfg.idp_entity_id, self.cfg.xmlsec_binary)

    def request_url(self, request_id):
        """Where to send the browser: a forced login, answering
        `request_id`."""
        _, info = self.client().prepare_for_authenticate(
            entityid=self.cfg.idp_entity_id, binding=BINDING_HTTP_REDIRECT,
            message_id=request_id, force_authn="true")
        return dict(info["headers"])["Location"]

    def parse(self, response, request_id):
        """Checks a Response (base64, as posted) to `request_id`; returns
        pysaml2's AuthnResponse."""
        try:
            resp = self.client().parse_authn_request_response(
                response, BINDING_HTTP_POST,
                outstanding={request_id: "/"})
        except AuthFailure:
            raise
        except StatusError as e:
            raise AuthFailure("The institution login was cancelled or "
                              "refused, so nothing was signed.",
                              f"SAML status: {e}", counts=False) from None
        except Exception as e:  # pysaml2 signals a bad reply many ways
            raise AuthFailure(UNVERIFIED, f"SAML Response: "
                              f"{type(e).__name__}: {e}") from None
        if resp is None or resp.assertion is None:
            raise AuthFailure(UNVERIFIED, "SAML Response: no assertion")
        if resp.issuer() != self.cfg.idp_entity_id:
            raise AuthFailure(UNVERIFIED, f"SAML Response from "
                              f"{resp.issuer()!r}")
        return resp


def check_stored(ev, idp_entity_id, cert_der, xmlsec_binary=None):
    """What is wrong (or "") when a stored Response, in a login evidence
    object, is checked against one signing certificate of the provider:
    that it answers the request the object states, that the request was
    made for the object's intent, and that the certificate signed it.  Its
    validity window, long past, is not checked."""
    from ...core import loginkeys
    raw = base64.b64encode(ev.reply.encode()).decode()
    request_id = in_response_to(raw)
    if not request_id or request_id != ev.request["id"]:
        return "it answers another request than its evidence object states"
    if not request_id.startswith(f"_{ev.intent_id}-"):
        return "it answers a request for another signing"
    try:
        client = make_client(
            ev.request["sp_entity_id"], ev.request["acs_url"],
            loginkeys.saml_metadata(idp_entity_id, cert_der), idp_entity_id,
            xmlsec_binary, time_diff=10 ** 9)
        resp = client.parse_authn_request_response(
            raw, BINDING_HTTP_POST, outstanding={request_id: "/"})
    except AuthFailure as e:
        return e.reason
    except Exception as e:  # pysaml2 signals a bad reply many ways
        return f"{type(e).__name__}: {e}"
    if resp is None or resp.assertion is None:
        return "it has no assertion"
    if resp.issuer() != idp_entity_id:
        return f"it comes from {resp.issuer()!r}"
    return ""


def sp_metadata(cfg, acs_url):
    """This service's own SAML metadata, for central IT to register it with
    the login system.  It has no certificates: requests are not signed, and
    replies need not be encrypted."""
    sp = {"endpoints": {"assertion_consumer_service": [
              (acs_url, BINDING_HTTP_POST)]},
          "authn_requests_signed": False,
          "want_assertions_signed": True,
          "want_response_signed": False}
    if cfg.subject_attribute:
        sp.update(required_attributes=[cfg.subject_attribute],
                  requested_attribute_name_format=NAME_FORMAT_BASIC)
    else:
        sp["name_id_format"] = [NAMEID_FORMAT_PERSISTENT]
    conf = SPConfig().load({"entityid": cfg.sp_entity_id,
                            "name": "qms-signer", "service": {"sp": sp}})
    conf.xmlsec_binary = None  # no list of xmlsec1's algorithms
    return str(entity_descriptor(conf))


def in_response_to(response):
    """The request a Response (base64, as posted) names.  Read before the
    Response is checked, only to find where to hold it; None if it cannot
    be read."""
    if not response or len(response) > MAX_RESPONSE:
        return None
    try:
        root = ElementTree.fromstring(base64.b64decode(response))
    except (ValueError, ElementTree.ParseError):
        return None
    if root.tag != RESPONSE_TAG:
        return None
    return root.get("InResponseTo")


# --- requests in progress ---------------------------------------------------

def start(conn, provider, *, purpose, forge_user_id, intent_id=None):
    """Records a request in progress; returns the URL to send the browser
    to.  For a signing, the request's ID carries the intent's ID."""
    request_id = (f"_{intent_id}-{secrets.token_hex(8)}" if intent_id
                  else f"_{secrets.token_hex(16)}")
    url = provider.request_url(request_id)
    conn.execute("DELETE FROM saml_requests WHERE created < ?",
                 (time.time() - FLOW_TTL_S,))
    conn.execute("INSERT INTO saml_requests (id, purpose, forge_user_id, "
                 "intent_id, created) VALUES (?, ?, ?, ?, ?)",
                 (request_id, purpose, forge_user_id, intent_id,
                  time.time()))
    return url


def hold(conn, request_id, response):
    """Keeps a Response against the request it names, if that request is in
    progress and has no Response yet.  Returns whether it was kept."""
    cur = conn.execute(
        "UPDATE saml_requests SET response = ? WHERE id = ? AND response IS "
        "NULL AND created >= ?",
        (response, request_id or "", time.time() - FLOW_TTL_S))
    return cur.rowcount == 1


def take(conn, request_id):
    """The request with its Response, removed so it is used once."""
    row = conn.execute("SELECT * FROM saml_requests WHERE id = ?",
                       (request_id,)).fetchone()
    if row is None:
        return None
    conn.execute("DELETE FROM saml_requests WHERE id = ?", (request_id,))
    if row["created"] < time.time() - FLOW_TTL_S or row["response"] is None:
        return None
    return dict(row)


def first_use(conn, resp):
    """Records the assertion as used; refuses one used before."""
    now = time.time()
    until = max((resp.not_on_or_after or 0) + LEEWAY_S, now + FLOW_TTL_S)
    conn.execute("DELETE FROM saml_seen WHERE until < ?", (now,))
    try:
        conn.execute("INSERT INTO saml_seen (assertion_id, until) VALUES "
                     "(?, ?)", (resp.assertion.id, until))
    except sqlite3.IntegrityError:
        raise AuthFailure("The institution login's reply has been used "
                          "already.", "SAML assertion replayed") from None


# --- what the Response says -------------------------------------------------

def raw_xml(response):
    """The Response itself, whose SHA-256 the signature record states."""
    return base64.b64decode(response).decode("utf-8")


def account(resp, cfg):
    """The person's ID at the provider: the subject attribute's value, or
    the persistent NameID."""
    if cfg.subject_attribute:
        values = resp.ava.get(cfg.subject_attribute) or []
        if len(values) != 1:
            raise AuthFailure("The institution login did not say who you "
                              "are.", f"attribute {cfg.subject_attribute} "
                              f"has {len(values)} values", counts=False)
        value = values[0]
    else:
        nameid = resp.name_id
        if nameid is None or nameid.format != NAMEID_FORMAT_PERSISTENT:
            raise AuthFailure("The institution login did not say who you "
                              "are.", "no persistent NameID", counts=False)
        value = nameid.text
    if not isinstance(value, str) or not value.isprintable() or (
            "; " in value):
        raise AuthFailure("The institution login did not say who you are.",
                          f"unusable subject value {value!r}", counts=False)
    return value


def subject(resp, cfg):
    """The signer's identity, as the registry and the record state it."""
    part = (f"attribute={cfg.subject_attribute}; value="
            if cfg.subject_attribute else "nameid=")
    return f"issuer={resp.issuer()}; {part}{account(resp, cfg)}"


def authn_instant(resp):
    info = resp.authn_info()
    if not info or not info[0][2]:
        raise AuthFailure("The institution login did not say when you "
                          "logged in, so the login cannot be used for "
                          "signing.", "no AuthnInstant", counts=False)
    return float(calendar.timegm(str_to_time(info[0][2])))


def check_strength(resp, cfg):
    """The institution's two-factor requirement, if any."""
    if cfg.require_authn_context:
        refs = [ref for ref, _, _ in resp.authn_info()]
        if not set(refs) & set(cfg.require_authn_context):
            raise AuthFailure("Your login did not use the second factor "
                              "that signing requires.",
                              f"AuthnContextClassRef {refs} has none of "
                              f"{cfg.require_authn_context}", counts=False)
