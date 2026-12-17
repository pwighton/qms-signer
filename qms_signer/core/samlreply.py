"""Checking a SAML Response kept in a login evidence object
(core/loginevidence.py) against one signing certificate of the identity
provider.

This is the one part of the verifier that needs more than Python, git,
ssh-keygen and openssl: the pysaml2 library and the xmlsec1 program, the
same two the service checks a login with.  They are loaded only when a SAML
login is checked, so a repository whose signatures were all made with OIDC
or the Forgejo password needs neither.

pysaml2 checks the signature on the assertion, against metadata made from
the one certificate (core/loginkeys.py), the audience, and that the
Response answers the request the object states.  The validity window, long
past, is not checked.
"""

import base64
import calendar
import os
import shutil
from dataclasses import dataclass, field

from . import loginkeys
from .errors import ToolError

RESPONSE_TAG = "{urn:oasis:names:tc:SAML:2.0:protocol}Response"
LATER = 10 ** 9  # seconds: a stored reply's validity window is ignored
MAX_RESPONSE = 256 * 1024
WRONG_REQUEST = "it answers another request than its evidence object states"
OTHER_SIGNING = "it answers a request for another signing"
NOT_THIS_SIGNING = (WRONG_REQUEST, OTHER_SIGNING)
NEEDS = ("checking a SAML login needs the pysaml2 library and the xmlsec1 "
         "program")


@dataclass(frozen=True)
class SamlReply:
    """What a verified Response says."""
    issuer: str
    name_id: str | None
    attributes: dict = field(default_factory=dict)
    authn_instant: float | None = None


def xmlsec_binary():
    """The xmlsec1 program: QMS_XMLSEC1, or the one on PATH."""
    return os.environ.get("QMS_XMLSEC1") or None


def in_response_to(xml_text):
    """The request a Response names, read before the Response is checked;
    None if it cannot be read."""
    try:
        from defusedxml import ElementTree
    except ImportError:
        raise ToolError(NEEDS) from None
    if not xml_text or len(xml_text) > MAX_RESPONSE:
        return None
    try:
        root = ElementTree.fromstring(xml_text)
    except Exception:  # defusedxml raises several unrelated types
        return None
    if root.tag != RESPONSE_TAG:
        return None
    return root.get("InResponseTo")


def _library():
    try:
        from saml2 import BINDING_HTTP_POST
        from saml2.client import Saml2Client
        from saml2.config import SPConfig
        from saml2.time_util import str_to_time
    except ImportError:
        raise ToolError(NEEDS + " (pysaml2 is not installed)") from None
    return BINDING_HTTP_POST, Saml2Client, SPConfig, str_to_time


def _client(sp_entity_id, acs_url, metadata, binary):
    BINDING_HTTP_POST, Saml2Client, SPConfig, _ = _library()
    if not shutil.which(binary or "xmlsec1"):
        raise ToolError(NEEDS + " (xmlsec1 was not found)")
    conf = {
        "entityid": sp_entity_id,
        "metadata": {"inline": [metadata]},
        "allow_unknown_attributes": True,
        "accepted_time_diff": LATER,
        "service": {"sp": {
            "endpoints": {"assertion_consumer_service": [
                (acs_url, BINDING_HTTP_POST)]},
            "allow_unsolicited": False,
            "authn_requests_signed": False,
            "want_assertions_signed": True,
            "want_response_signed": False,
        }},
    }
    if binary:
        conf["xmlsec_binary"] = binary
    return Saml2Client(config=SPConfig().load(conf))


def check(ev, idp_entity_id, cert_der, binary=None):
    """Checks a SAML evidence object against one certificate.  Returns
    (what is wrong or "", SamlReply or None).  Raises ToolError if pysaml2
    or xmlsec1 is missing."""
    request_id = in_response_to(ev.reply)
    if not request_id or request_id != ev.request["id"]:
        return WRONG_REQUEST, None
    if not request_id.startswith(f"_{ev.intent_id}-"):
        return OTHER_SIGNING, None
    binary = binary or xmlsec_binary()
    BINDING_HTTP_POST, _, _, str_to_time = _library()
    try:
        client = _client(ev.request["sp_entity_id"], ev.request["acs_url"],
                         loginkeys.saml_metadata(idp_entity_id, cert_der),
                         binary)
        resp = client.parse_authn_request_response(
            base64.b64encode(ev.reply.encode()).decode(), BINDING_HTTP_POST,
            outstanding={request_id: "/"})
    except ToolError:
        raise
    except Exception as e:  # pysaml2 signals a bad reply many ways
        return f"{type(e).__name__}: {e}", None
    if resp is None or resp.assertion is None:
        return "it has no assertion", None
    if resp.issuer() != idp_entity_id:
        return f"it comes from {resp.issuer()!r}", None
    instant = None
    try:
        info = resp.authn_info()
        if info and info[0][2]:
            instant = float(calendar.timegm(str_to_time(info[0][2])))
    except Exception:  # an AuthnInstant that cannot be read is none
        instant = None
    name_id = resp.name_id.text if resp.name_id is not None else None
    return "", SamlReply(resp.issuer(), name_id, dict(resp.ava or {}),
                         instant)
