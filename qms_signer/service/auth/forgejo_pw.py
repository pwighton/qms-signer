"""The "Forgejo password" method (design plan, *Re-authentication methods*):
the person types their Forgejo username, password and, if enrolled, their
authenticator code into a form on the service, which checks them against
Forgejo's API.  It is the weakest method: there is no evidence from a third
party, and a Forgejo site admin could reset a password and sign.

Checks, in order:
- the username is the one the session was identified with, and has no `@`
  (Forgejo would otherwise accept an email address);
- the password is not empty and not `x-oauth-basic`, which Forgejo reads as
  "the username is a token";
- the token probe: `GET /api/v1/user` with `Bearer <password>` must be
  refused, because Forgejo accepts an access token in the password slot
  and then never asks for the two-factor code;
- `GET /api/v1/user` with the username and password (and the code in
  `X-Forgejo-OTP`) must succeed, for the identified account, with a login
  source in the allowlist (default: local accounts only, since accounts
  from OAuth2 sources can set a password without knowing an old one);
- a code is accepted once only: Forgejo's Basic auth does not remember used
  codes, so the service does, for 5 minutes (Forgejo accepts a code for
  90 s).  A reused code is refused but does not count towards the lockout,
  since it is far more often the person signing twice within a minute.

Users with WebAuthn keys are refused by Forgejo.  The service cannot tell
whether a person has two-factor enrolled, so it records only whether a code
was supplied.
"""

import hashlib
import time

from .base import AuthFailure, AuthResult

METHOD = "forgejo"
CODE_MEMORY_S = 300
WRONG = "The username, password or code is not correct."


def _code_hash(user_id, code):
    return hashlib.sha256(f"{user_id}:{code}".encode()).hexdigest()


def check(conn, forgejo, user, form, allowed_sources):
    """Checks the form against Forgejo for the identified `user` (a dict
    with id and username).  Returns an AuthResult or raises AuthFailure."""
    username = form.get("username", "")
    password = form.get("password", "")
    code = form.get("code", "").strip()
    if username != user["username"] or "@" in username:
        raise AuthFailure("Enter the username you are logged in with.",
                          "the username is not the identified account")
    if not password or password == "x-oauth-basic":
        raise AuthFailure(WRONG, "empty or reserved password")
    if code and not (code.isdigit() and len(code) in (6, 8)):
        raise AuthFailure(WRONG, "malformed two-factor code")

    status, _ = forgejo.status_code(
        "GET", "/api/v1/user", headers={"Authorization": f"Bearer {password}"})
    if status != 401:
        raise AuthFailure(
            "That is an access token, not your password.  Enter your Forgejo "
            "password.", "an access token was entered as the password")

    headers = {"X-Forgejo-OTP": code} if code else {}
    status, body = forgejo.status_code("GET", "/api/v1/user",
                                       auth=(username, password),
                                       headers=headers)
    if status != 200:
        raise AuthFailure(WRONG, f"Forgejo refused the credentials ({status})")
    if body.get("id") != user["id"]:
        raise AuthFailure(WRONG, "the credentials are another person's")
    if body.get("source_id", 0) not in allowed_sources:
        raise AuthFailure(
            "Your account signs in through another login system, so it "
            "cannot use this method.", "login source not allowed",
            counts=False)

    now = time.time()
    if code:
        conn.execute("DELETE FROM totp_used WHERE used < ?",
                     (now - CODE_MEMORY_S,))
        seen = conn.execute(
            "SELECT 1 FROM totp_used WHERE forge_user_id = ? AND "
            "code_hash = ?", (user["id"], _code_hash(user["id"], code))
        ).fetchone()
        if seen:
            raise AuthFailure("That code has been used already.  Wait for "
                              "the next one.", "two-factor code replayed",
                              counts=False)
        conn.execute("INSERT INTO totp_used (forge_user_id, code_hash, used) "
                     "VALUES (?, ?, ?)",
                     (user["id"], _code_hash(user["id"], code), now))
    return AuthResult(METHOD, f"user_id={user['id']}", now,
                      f"none; otp_supplied={'yes' if code else 'no'}")
