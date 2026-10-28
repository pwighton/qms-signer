"""Phase 0: Authlib works with Keycloak's public/internal address split.

Usage: authlib_split_check.py <internal base>

Discovery and token calls go to the internal address; the browser uses the
public one, as in the compose demo.
"""

import secrets
import sys
import time
from urllib.parse import urljoin

import requests
from authlib.integrations.requests_client import OAuth2Session
from authlib.jose import JsonWebKey, jwt
from authlib.oidc.core import CodeIDToken
from bs4 import BeautifulSoup

from kc_oidc_check import browser_client, report
import kc_oidc_check

CLIENT, SECRET = "qms-signer-oidc", "qms-signer-oidc-secret"
REDIRECT = "http://localhost:8000/auth/oidc/callback"


def main():
    internal = sys.argv[1]
    meta = requests.get(
        f"{internal}/realms/demo/.well-known/openid-configuration",
        timeout=10).json()
    keys = JsonWebKey.import_key_set(
        requests.get(meta["jwks_uri"], timeout=10).json())
    oauth = OAuth2Session(CLIENT, SECRET, scope="openid",
                          redirect_uri=REDIRECT,
                          code_challenge_method="S256")
    verifier = secrets.token_urlsafe(48)
    nonce = secrets.token_urlsafe(16)
    url, state = oauth.create_authorization_url(
        meta["authorization_endpoint"], nonce=nonce, prompt="login",
        max_age=0, code_verifier=verifier)
    report(url.startswith("http://keycloak.localhost:8080/"),
           "authorization URL uses the public address")

    b = browser_client()
    page = b.get(url)
    form = BeautifulSoup(page.text, "html.parser").find(
        "form", id="kc-form-login")
    t0 = int(time.time())
    r = b.post(urljoin(str(page.url), form["action"]),
               data={"username": "alice", "password": "alice-demo",
                     "credentialId": ""})
    token = oauth.fetch_token(
        meta["token_endpoint"], authorization_response=r.headers["location"],
        code_verifier=verifier)
    report(meta["token_endpoint"].startswith(internal),
           "token fetched over the internal address")
    claims = jwt.decode(token["id_token"], keys, claims_cls=CodeIDToken,
                        claims_options={"iss": {"values": [meta["issuer"]]}},
                        claims_params={"nonce": nonce, "client_id": CLIENT,
                                       "max_age": 0})
    claims.validate()
    report(claims["iss"] == "http://keycloak.localhost:8080/realms/demo",
           "Authlib validates iss against the public issuer")
    report(claims["auth_time"] >= t0, "auth_time is fresh",
           claims["auth_time"] - t0)

    # Authlib does not compare auth_time with max_age=0: a stale auth_time
    # still validates, so qms-signer checks it itself.
    stale = CodeIDToken(dict(claims, auth_time=claims["auth_time"] - 3600),
                        {"alg": "RS256"}, options={},
                        params={"nonce": nonce, "client_id": CLIENT,
                                "max_age": 0})
    try:
        stale.validate(now=claims["iat"])
        outcome = "accepted"
    except Exception as e:  # noqa: BLE001
        outcome = f"refused ({type(e).__name__})"
    report(outcome == "accepted",
           "Authlib accepts an hour-old auth_time with max_age=0", outcome)
    return kc_oidc_check.failures


if __name__ == "__main__":
    sys.exit(main())
