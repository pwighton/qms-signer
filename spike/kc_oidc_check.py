"""Phase 0, item 5: Keycloak OIDC forced re-authentication.

Usage: kc_oidc_check.py <public base> <internal base> <mailpit base>

Drives the browser side of the authorization code flow with httpx (the
public address) and the token exchange over the back channel (the internal
address), as qms-signer will.
"""

import base64
import hashlib
import http.cookiejar
import secrets
import sys
import time
from urllib.parse import parse_qs, urljoin, urlparse

import httpx
import requests
from bs4 import BeautifulSoup
from joserfc import jwt
from joserfc.jwk import KeySet

REALM = "demo"
CLIENT = "qms-signer-oidc"
SECRET = "qms-signer-oidc-secret"
REDIRECT = "http://localhost:8000/auth/oidc/callback"

failures = 0


def allow_secure_cookies_on_localhost():
    """Send Secure cookies to *.localhost over HTTP, as browsers do.

    Keycloak marks its login cookies Secure even over HTTP; browsers treat
    localhost names as secure contexts, but http.cookiejar does not.  httpx
    copies cookies into a jar with the default policy on every request, so
    the default policy itself is patched (test processes only).
    """
    policy = http.cookiejar.DefaultCookiePolicy
    if getattr(policy, "_localhost_patched", False):
        return
    original = policy.return_ok_secure

    def return_ok_secure(self, cookie, request):
        host = urlparse(request.get_full_url()).hostname or ""
        if host == "localhost" or host.endswith(".localhost"):
            return True
        return original(self, cookie, request)

    policy.return_ok_secure = return_ok_secure
    policy._localhost_patched = True


def browser_client():
    allow_secure_cookies_on_localhost()
    return httpx.Client(follow_redirects=False, timeout=15)


def report(ok, name, detail=""):
    """ok=None prints an INFO line that records behaviour."""
    global failures
    if ok is None:
        tag = "INFO"
    else:
        tag = "PASS" if ok else "FAIL"
        failures += 0 if ok else 1
    print(f"{tag}  {name}{'  ' + str(detail) if detail else ''}", flush=True)


class Flow:
    def __init__(self, public, internal):
        self.public = f"{public}/realms/{REALM}"
        self.internal = f"{internal}/realms/{REALM}"
        self.browser = browser_client()
        conf = requests.get(
            f"{self.internal}/.well-known/openid-configuration", timeout=10
        ).json()
        self.issuer = conf["issuer"]
        self.auth_url = conf["authorization_endpoint"]
        self.token_url = conf["token_endpoint"]
        self.jwks = KeySet.import_key_set(
            requests.get(conf["jwks_uri"], timeout=10).json()
        )

    def authorize(self, username, password, **extra):
        """Returns (form_shown, claims or None, error text)."""
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode()).digest()
        ).rstrip(b"=").decode()
        nonce = secrets.token_urlsafe(16)
        params = {
            "client_id": CLIENT, "response_type": "code", "scope": "openid",
            "redirect_uri": REDIRECT, "state": secrets.token_urlsafe(16),
            "nonce": nonce, "code_challenge": challenge,
            "code_challenge_method": "S256", **extra,
        }
        r = self.browser.get(self.auth_url, params=params)
        form_shown = False
        if r.status_code == 200:
            form_shown = True
            form = BeautifulSoup(r.text, "html.parser").find(
                "form", id="kc-form-login"
            )
            if form is None:
                return form_shown, None, "no login form"
            action = urljoin(str(r.url), form["action"])
            r = self.browser.post(
                action,
                data={"username": username, "password": password,
                      "credentialId": ""},
            )
        loc = r.headers.get("location", "")
        if not loc.startswith(REDIRECT):
            text = BeautifulSoup(r.text, "html.parser")
            err = text.find(id="input-error") or text.find(
                class_="pf-v5-c-alert__title") or text.find(
                class_="alert-error")
            return form_shown, None, (err.get_text(" ", strip=True)
                                      if err else f"HTTP {r.status_code}")
        code = parse_qs(urlparse(loc).query)["code"][0]
        t = requests.post(
            self.token_url,
            data={"grant_type": "authorization_code", "code": code,
                  "redirect_uri": REDIRECT, "code_verifier": verifier},
            auth=(CLIENT, SECRET), timeout=10,
        )
        t.raise_for_status()
        tok = jwt.decode(t.json()["id_token"], self.jwks)
        claims = tok.claims
        assert claims["nonce"] == nonce, "nonce mismatch"
        return form_shown, claims, ""


def main():
    public, internal, mailpit = sys.argv[1:4]
    f = Flow(public, internal)
    report(f.issuer == f"{public}/realms/{REALM}", "issuer is the public name",
           f.issuer)
    report(f.token_url.startswith(internal), "token endpoint is internal",
           f.token_url)

    t1 = int(time.time())
    shown, c1, err = f.authorize("alice", "alice-demo")
    report(shown and c1 is not None, "first login shows the form", err)
    report(c1 is not None and c1["iss"] == f.issuer,
           "ID token iss is the public issuer")
    report(c1 is not None and c1["auth_time"] >= t1 - 1, "auth_time fresh")
    report(c1 is not None and c1["sub"] == "0a11ce00-0000-4000-8000-000000000001",
           "sub is the fixed user ID", c1 and c1["sub"])

    time.sleep(3)
    shown, c2, err = f.authorize("alice", "alice-demo")
    report(not shown and c2 is not None and c2["auth_time"] == c1["auth_time"],
           "without prompt=login, SSO answers silently with the old auth_time",
           err)

    time.sleep(2)
    t3 = int(time.time())
    shown, c3, err = f.authorize("alice", "alice-demo",
                                 prompt="login", max_age="0")
    report(shown and c3 is not None and c3["auth_time"] >= t3,
           "prompt=login max_age=0 shows the form and gives a fresh auth_time",
           err or f"auth_time={c3 and c3['auth_time']} t3={t3}")

    time.sleep(2)
    t4 = int(time.time())
    shown, c4, err = f.authorize("alice", "alice-demo", max_age="0")
    report(c4 is not None,
           "max_age=0 alone",
           f"form_shown={shown} auth_time-t4={c4 and c4['auth_time'] - t4}")

    # Inside Alice's session, the re-authentication form is for Alice.
    r = f.browser.get(f.auth_url, params={
        "client_id": CLIENT, "response_type": "code", "scope": "openid",
        "redirect_uri": REDIRECT, "state": "s", "nonce": "n",
        "code_challenge": "x" * 43, "code_challenge_method": "S256",
        "prompt": "login", "max_age": "0"})
    page = BeautifulSoup(r.text, "html.parser")
    user_input = page.find("input", id="username")
    attempted = page.find(id="kc-attempted-username")
    report(user_input is None and attempted is not None,
           "re-auth form inside a session shows the username fixed",
           f"attempted={attempted and attempted.get_text(strip=True)!r}")
    shown, c5, err = f.authorize("bob", "bob-demo", prompt="login",
                                 max_age="0")
    report(c5 is None,
           "Bob's password in Alice's session is refused (counts as "
           "Alice's failure)", err)

    # In a fresh browser (no Keycloak session), anyone can log in, so the
    # service must compare sub with the person who started the intent.
    fresh = Flow(public, internal)
    shown, c6, err = fresh.authorize("bob", "bob-demo", prompt="login",
                                     max_age="0")
    report(c6 is not None and c6["sub"] != c1["sub"],
           "fresh browser: another person's login yields their sub "
           "(the service must compare it)", c6 and c6["preferred_username"])

    # Lockout: five wrong passwords, then the right one, in a fresh browser.
    requests.delete(f"{mailpit}/api/v1/messages", timeout=10)
    lock = Flow(public, internal)
    errors = [lock.authorize("bob", "wrong", prompt="login",
                             max_age="0")[2] for _ in range(5)]
    shown, c7, err = lock.authorize("bob", "bob-demo", prompt="login",
                                    max_age="0")
    report(c7 is None, "after 5 failures the right password is refused",
           f"errors: {errors[0]!r} ... then {err!r}")
    time.sleep(2)
    msgs = requests.get(f"{mailpit}/api/v1/messages", timeout=10).json()
    to_bob = [m["Subject"] for m in msgs.get("messages", [])
              if m["To"][0]["Address"] == "bob@demo.localhost"]
    report(bool(to_bob), "Keycloak emailed bob about login errors",
           f"{len(to_bob)} emails: {sorted(set(to_bob))}")
    return failures


if __name__ == "__main__":
    sys.exit(main())
