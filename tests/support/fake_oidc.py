"""A small OpenID Connect provider for the service's tests.

It serves the discovery document, its keys and the token endpoint, as an
in-process HTTP server, and issues ID tokens signed with an RSA key (or, to
test refusals, with another key or algorithm).  The test plays the
browser: it reads the authorization URL the service redirected to, and
calls `login()` to get the callback URL the provider would send the browser
back to.  As with Keycloak in the demo, the issuer (public) differs from
the address the service fetches from (internal).
"""

import base64
import hashlib
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

from joserfc import jwt
from joserfc.jwk import OctKey, RSAKey

from tests.support.demo import ISS

CLIENT_ID = "qms-signer-oidc"
CLIENT_SECRET = "oidc-secret"


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class FakeOidc:
    def __init__(self, issuer=ISS):
        self.issuer = issuer
        self.key = RSAKey.generate_key(2048, parameters={"kid": "k1"})
        self.codes = {}  # code -> (raw ID token, PKCE challenge)
        self.token_requests = []

    def start(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, code, obj):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                path = urlparse(self.path).path
                if path.endswith("/.well-known/openid-configuration"):
                    return self._json(200, fake.discovery())
                if path.endswith("/certs"):
                    return self._json(200, {"keys": [
                        fake.key.as_dict(private=False)]})
                self._json(404, {})

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                form = {k: v[0] for k, v in parse_qs(
                    self.rfile.read(length).decode()).items()}
                fake.token_requests.append((self.headers.get(
                    "Authorization"), form))
                expected = "Basic " + base64.b64encode(
                    f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
                if self.headers.get("Authorization") != expected:
                    return self._json(401, {"error": "invalid_client"})
                entry = fake.codes.pop(form.get("code"), None)
                if entry is None:
                    return self._json(400, {"error": "invalid_grant"})
                token, challenge = entry
                verifier = form.get("code_verifier", "")
                if b64url(hashlib.sha256(verifier.encode()).digest()) != (
                        challenge):
                    return self._json(400, {"error": "invalid_grant",
                                            "error_description": "PKCE"})
                self._json(200, {"access_token": "at", "token_type":
                                 "Bearer", "id_token": token})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.internal = (f"http://127.0.0.1:{self.server.server_port}"
                         "/realms/demo")
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()
        return self

    def stop(self):
        self.server.shutdown()

    def discovery(self):
        return {"issuer": self.issuer,
                "authorization_endpoint":
                    f"{self.issuer}/protocol/openid-connect/auth",
                "token_endpoint": f"{self.internal}/token",
                "jwks_uri": f"{self.internal}/certs",
                "id_token_signing_alg_values_supported": ["RS256"]}

    def mint(self, claims, key=None, alg="RS256"):
        if alg == "none":
            head = b64url(json.dumps({"alg": "none"}).encode())
            body = b64url(json.dumps(claims).encode())
            return f"{head}.{body}."
        return jwt.encode({"alg": alg, "kid": "k1"}, claims,
                          key or self.key)

    def hs256_with_public_key(self, claims):
        """The algorithm-confusion attack: HS256 keyed with the public key."""
        pem = self.key.as_pem(private=False)
        return jwt.encode({"alg": "HS256"}, claims, OctKey.import_key(pem))

    def login(self, auth_url, sub, token=None, **claims):
        """What the provider sends back after a login, as the callback URL.
        `claims` override the defaults; `token` replaces the token whole
        (a callable given the default claims)."""
        q = {k: v[0] for k, v in parse_qs(urlparse(auth_url).query).items()}
        now = int(time.time())
        body = {"iss": self.issuer, "aud": CLIENT_ID, "sub": sub,
                "exp": now + 300, "iat": now, "auth_time": now,
                "nonce": q["nonce"], "azp": CLIENT_ID}
        body.update(claims)
        body = {k: v for k, v in body.items() if v is not None}
        raw = token(body) if token else self.mint(body)
        code = secrets.token_urlsafe(16)
        self.codes[code] = (raw, q["code_challenge"])
        self.last_token = raw
        return f"{q['redirect_uri']}?" + urlencode({"code": code,
                                                    "state": q["state"]})
