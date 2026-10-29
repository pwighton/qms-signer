"""Local Forgejo accounts, for the end-to-end test of the password method.

The demo people log in through Keycloak and have no Forgejo password, so
that test makes its own people with local accounts (Phase 0's helpers,
ported to httpx).  Forgejo 16's web forms carry no CSRF field (F11), but one
is sent if present.
"""

import base64
import hashlib
import hmac
import re
import struct
import time
from urllib.parse import urljoin

import httpx
from bs4 import BeautifulSoup


def totp(secret, at=None):
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    counter = int((at or time.time()) // 30)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 1000000
    return f"{code:06d}"


def _csrf(soup):
    field = soup.find("input", attrs={"name": "_csrf"})
    return {"_csrf": field["value"]} if field else {}


def web_login(client, base, user, password, totp_secret=None):
    """Logs a browser in with Forgejo's own login form."""
    page = client.get(f"{base}/user/login")
    r = client.post(f"{base}/user/login", data={
        **_csrf(BeautifulSoup(page.text, "html.parser")),
        "user_name": user, "password": password})
    if "/user/two_factor" in str(r.url):
        soup = BeautifulSoup(r.text, "html.parser")
        r = client.post(urljoin(str(r.url), "/user/two_factor"), data={
            **_csrf(soup), "passcode": totp(totp_secret)})
    assert "/user/login" not in str(r.url), "Forgejo login failed"
    return r


def enroll_totp(client, base):
    """Enrols the logged-in browser's user in TOTP; returns the secret."""
    url = f"{base}/user/settings/security/two_factor/enroll"
    soup = BeautifulSoup(client.get(url).text, "html.parser")
    secret = soup.find("img", src=re.compile("^data:image"))["alt"]
    client.post(url, data={**_csrf(soup), "passcode": totp(secret)})
    return secret


class Admin:
    """Forgejo's API as the site admin, optionally acting as another user
    (the Sudo header)."""

    def __init__(self, base, auth):
        self.base = base
        self.auth = auth

    def api(self, method, path, body=None, sudo=None, auth=None,
            ok=(200, 201, 204)):
        headers = {"Sudo": sudo} if sudo else {}
        r = httpx.request(method, f"{self.base}/api/v1{path}", json=body,
                          auth=auth or self.auth, headers=headers,
                          timeout=30)
        assert r.status_code in ok, f"{method} {path}: {r.status_code} " \
            f"{r.text[:300]}"
        if r.status_code == 404 or not r.content:
            return None
        return r.json()
