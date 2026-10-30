"""Institution login by OpenID Connect (design plan, *Re-authentication
methods*).

The request forces a fresh login (`prompt=login`, `max_age=0`), uses PKCE,
and carries the intent's ID as its nonce, so the provider's signed ID token
says, in effect, "this person logged in for this intent" and cannot be
reused for any other signing.  The reply is checked here, not by a library
default:
- the ID token's signature, against the provider's keys fetched now, with
  only asymmetric algorithms accepted;
- `iss`, `aud` (and `azp` when there are several audiences), `exp`, `iat`
  and `nonce`;
- `auth_time`, which must be present: the time the person actually logged
  in, checked against the intent by the caller (Authlib skips this check
  when `max_age=0`);
- optionally `amr` or `acr`, when the institution requires two-factor.

Whether the provider really asked for the password is not something the
token can prove; that is established by validation (design plan, *What the
login system must do*, and docs/login-system-requirements.md).
"""

import base64
import hashlib
import secrets
import time
from urllib.parse import urlencode

import requests
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet
from joserfc.jwt import JWTClaimsRegistry

from .base import AuthFailure

METHOD = "oidc"
SAFE_ALGORITHMS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
                   "ES256", "ES384", "ES512", "EdDSA")
FLOW_TTL_S = 600
LEEWAY_S = 60


class Provider:
    """The provider's discovery document, keys and token endpoint."""

    def __init__(self, cfg, timeout=15):
        self.cfg = cfg
        self.timeout = timeout
        self._meta = None
        self._meta_at = 0

    def metadata(self):
        if self._meta is None or time.time() - self._meta_at > 600:
            try:
                r = requests.get(self.cfg.discovery_url,
                                 timeout=self.timeout)
                r.raise_for_status()
                meta = r.json()
            except (requests.RequestException, ValueError) as e:
                raise AuthFailure("The institution login could not be "
                                  "reached.  Please try again shortly.",
                                  f"discovery failed: {e}",
                                  counts=False) from None
            if meta.get("issuer", "").rstrip("/") != self.cfg.issuer:
                raise AuthFailure("The institution login is misconfigured.",
                                  f"discovery names issuer "
                                  f"{meta.get('issuer')!r}", counts=False)
            self._meta, self._meta_at = meta, time.time()
        return self._meta

    def keys(self):
        """The provider's JWKS, fetched now (and kept as evidence)."""
        try:
            r = requests.get(self.metadata()["jwks_uri"],
                             timeout=self.timeout)
            r.raise_for_status()
            return r.json()
        except (requests.RequestException, ValueError, KeyError) as e:
            raise AuthFailure("The institution login could not be reached.",
                              f"keys could not be fetched: {e}",
                              counts=False) from None

    def authorization_url(self, redirect_uri, state, nonce, challenge,
                          force=True):
        params = {"client_id": self.cfg.client_id, "response_type": "code",
                  "scope": "openid", "redirect_uri": redirect_uri,
                  "state": state, "nonce": nonce,
                  "code_challenge": challenge,
                  "code_challenge_method": "S256"}
        if force:
            params.update(prompt="login", max_age="0")
        return (f"{self.metadata()['authorization_endpoint']}?"
                + urlencode(params))

    def exchange(self, code, redirect_uri, verifier):
        try:
            r = requests.post(
                self.metadata()["token_endpoint"],
                data={"grant_type": "authorization_code", "code": code,
                      "redirect_uri": redirect_uri,
                      "code_verifier": verifier},
                auth=(self.cfg.client_id, self.cfg.client_secret),
                timeout=self.timeout)
        except requests.RequestException as e:
            raise AuthFailure("The institution login could not be reached.",
                              f"token request failed: {e}",
                              counts=False) from None
        if r.status_code != 200:
            raise AuthFailure("The institution login did not confirm the "
                              "login.  Please try again.",
                              f"token endpoint answered {r.status_code}: "
                              f"{r.text[:200]}")
        try:
            return r.json()["id_token"]
        except (ValueError, KeyError):
            raise AuthFailure("The institution login did not confirm the "
                              "login.", "no ID token in the reply") from None


# --- the flow ---------------------------------------------------------------

def start(conn, provider, redirect_uri, *, purpose, forge_user_id, nonce,
          intent_id=None, force=True):
    """Records a login in progress and returns the URL to send the browser
    to."""
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    conn.execute("DELETE FROM auth_flows WHERE created < ?",
                 (time.time() - FLOW_TTL_S,))
    conn.execute("INSERT INTO auth_flows (state, purpose, forge_user_id, "
                 "intent_id, nonce, code_verifier, created) VALUES "
                 "(?, ?, ?, ?, ?, ?, ?)",
                 (state, purpose, forge_user_id, intent_id, nonce, verifier,
                  time.time()))
    return provider.authorization_url(redirect_uri, state, nonce, challenge,
                                      force)


def take_flow(conn, state):
    """The login in progress with this state, removed so it is used once."""
    row = conn.execute("SELECT * FROM auth_flows WHERE state = ?",
                       (state or "",)).fetchone()
    if row is None:
        return None
    conn.execute("DELETE FROM auth_flows WHERE state = ?", (state,))
    if row["created"] < time.time() - FLOW_TTL_S:
        return None
    return dict(row)


def verify_id_token(raw, jwks, cfg, nonce, now=None):
    """Checks an ID token; returns its claims or raises AuthFailure."""
    now = int(now or time.time())
    try:
        token = jwt.decode(raw, KeySet.import_key_set(jwks),
                           algorithms=list(SAFE_ALGORITHMS))
    except (JoseError, ValueError, TypeError) as e:
        raise AuthFailure("The institution login's reply could not be "
                          "verified.", f"ID token signature: {e}") from None
    claims = token.claims
    registry = JWTClaimsRegistry(
        now=now, leeway=LEEWAY_S,
        iss={"essential": True, "value": cfg.issuer},
        aud={"essential": True, "value": cfg.client_id},
        sub={"essential": True}, exp={"essential": True},
        iat={"essential": True},
        nonce={"essential": True, "value": nonce})
    try:
        registry.validate(claims)
    except JoseError as e:
        raise AuthFailure("The institution login's reply could not be "
                          "verified.", f"ID token claims: {e}") from None
    aud = claims["aud"]
    if isinstance(aud, list) and len(aud) > 1 and claims.get(
            "azp") != cfg.client_id:
        raise AuthFailure("The institution login's reply could not be "
                          "verified.", "azp is not this service")
    if "azp" in claims and claims["azp"] != cfg.client_id:
        raise AuthFailure("The institution login's reply could not be "
                          "verified.", "azp is not this service")
    return claims


def check_strength(claims, cfg):
    """The institution's two-factor requirement, if any."""
    if cfg.require_amr_any:
        amr = claims.get("amr") or []
        if not set(amr) & set(cfg.require_amr_any):
            raise AuthFailure("Your login did not use the second factor "
                              "that signing requires.",
                              f"amr {amr} has none of {cfg.require_amr_any}",
                              counts=False)
    if cfg.require_acr and claims.get("acr") not in cfg.require_acr:
        raise AuthFailure("Your login was not strong enough for signing.",
                          f"acr {claims.get('acr')!r} is not one of "
                          f"{cfg.require_acr}", counts=False)


def auth_time(claims):
    value = claims.get("auth_time")
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise AuthFailure("The institution login did not say when you "
                          "logged in, so the login cannot be used for "
                          "signing.", "the ID token has no auth_time",
                          counts=False)
    return float(value)


def subject(claims, cfg):
    return f"iss={cfg.issuer}; sub={claims['sub']}"
