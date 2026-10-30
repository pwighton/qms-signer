"""A small SAML identity provider for the service's tests, built on
pysaml2's own IdP (`saml2.server.Server`).

It serves its metadata over HTTP, as Keycloak does, and answers the
AuthnRequests the service sends: the test plays the browser, reads the
redirect URL the service sent it to, and calls `login()` to get the
Response the provider's page would post back.  Options make the bad
replies the service must refuse: unsigned, signed with another key, for
another service, a stale AuthnInstant, an error status.
"""

import base64
import datetime
import os
import shutil
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT, samlp
from saml2.authn_context import PASSWORD
from saml2.config import IdPConfig, SPConfig
from saml2.metadata import entity_descriptor
from saml2.saml import NAMEID_FORMAT_PERSISTENT, NAMEID_FORMAT_TRANSIENT
from saml2.saml import NameID
from saml2.server import Server

from tests.support.demo import ISS

SP_ENTITY_ID = "qms-signer-saml"
OTHER_SP = "another-service"
ATTRIBUTE = "kc_user_id"


def xmlsec_binary():
    """xmlsec1: $QMS_XMLSEC1, on PATH, or Phase 0's build; None if none."""
    for candidate in (os.environ.get("QMS_XMLSEC1"), shutil.which("xmlsec1"),
                      str(Path.home() / ".local/opt/xmlsec1-env/bin/xmlsec1")):
        if candidate and Path(candidate).is_file():
            return candidate
    return None


def _key_and_cert(folder, name):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject)
            .issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    key_file, cert_file = folder / f"{name}.key", folder / f"{name}.crt"
    key_file.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(key_file), str(cert_file)


class FakeSaml:
    def __init__(self, folder, acs_url, xmlsec, entity_id=ISS):
        self.entity_id = entity_id
        self.acs_url = acs_url
        self.xmlsec = xmlsec
        sp_metadata = [str(entity_descriptor(SPConfig().load({
            "entityid": sp, "xmlsec_binary": xmlsec,
            "service": {"sp": {"endpoints": {"assertion_consumer_service": [
                (acs_url, BINDING_HTTP_POST)]}}}})))
            for sp in (SP_ENTITY_ID, OTHER_SP)]
        self.idp = self._server(folder, "idp", sp_metadata)
        # The same entity ID with a key the service does not know.
        self.impostor = self._server(folder, "impostor", sp_metadata)
        self.metadata = str(entity_descriptor(self.idp.config))

    def _server(self, folder, name, sp_metadata):
        key_file, cert_file = _key_and_cert(folder, name)
        return Server(config=IdPConfig().load({
            "entityid": self.entity_id, "xmlsec_binary": self.xmlsec,
            "key_file": key_file, "cert_file": cert_file,
            "metadata": {"inline": sp_metadata},
            "service": {"idp": {
                "endpoints": {"single_sign_on_service": [
                    (f"{self.entity_id}/protocol/saml",
                     BINDING_HTTP_REDIRECT)]},
                "policy": {"default": {
                    "lifetime": {"minutes": 5},
                    "attribute_restrictions": None,
                    "name_form": "urn:oasis:names:tc:SAML:2.0:"
                                 "attrname-format:basic"}}}}}))

    def start(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                data = fake.metadata.encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.metadata_url = (f"http://127.0.0.1:{self.server.server_port}"
                             "/realms/demo/protocol/saml/descriptor")
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()
        return self

    def stop(self):
        self.server.shutdown()

    def request(self, location):
        """The AuthnRequest in the URL the service redirected to."""
        q = parse_qs(urlparse(location).query)
        return self.idp.parse_authn_request(q["SAMLRequest"][0],
                                            BINDING_HTTP_REDIRECT).message

    def login(self, location, value, *, nameid="G-0001",
              nameid_format=NAMEID_FORMAT_PERSISTENT, instant=None,
              class_ref=PASSWORD, sign=True, impostor=False,
              audience=SP_ENTITY_ID, in_response_to=None, error=False):
        """The Response (base64, as posted) to the request in `location`,
        for the person whose subject attribute is `value`."""
        req = self.request(location)
        reply_to = req.id if in_response_to is None else in_response_to
        server = self.impostor if impostor else self.idp
        if error:
            resp = server.create_error_response(
                reply_to, self.acs_url,
                (samlp.STATUS_RESPONDER, "cancelled by the user"))
        else:
            resp = server.create_authn_response(
                {ATTRIBUTE: [value]} if value else {}, reply_to,
                self.acs_url, audience,
                name_id=NameID(format=nameid_format, text=nameid),
                authn={"class_ref": class_ref,
                       "authn_instant": int(instant or time.time())},
                sign_assertion=sign, sign_response=sign)
        return base64.b64encode(str(resp).encode()).decode()


TRANSIENT = NAMEID_FORMAT_TRANSIENT
