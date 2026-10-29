# What the login system must do

qms-signer makes each signer log in again at the moment of signing.  With
the university login (OIDC now, SAML from milestone M6), that login happens
at the institution's identity provider, which qms-signer does not control.
Several Part 11 requirements therefore rest on the login system, not on
qms-signer.  This document lists them, says why each is needed, and how it
is checked:

- **V**, a validation test, run before first use and again after any change
  to the login system (WI-003; design plan, *Rollout at an institute*,
  Phase 5);
- **C**, a configuration check, by the qms-signer administrator with
  central IT;
- **A**, the written agreement with central IT (WI-003), for what only IT
  can do or know;
- **S**, enforced by qms-signer itself on every signing.

Quotations are from 21 CFR Part 11 as published in the eCFR on
2026-10-27.

## Requirements

### L1. A forced login asks for the password

When qms-signer asks for a fresh login (`prompt=login` and `max_age=0`),
the login page asks for the password even if the person already has a
session.

Why: "each signing shall be executed using all of the electronic signature
components" when signings are not "performed during a single, continuous
period of controlled system access" (11.200(a)(1)(ii)).  qms-signer treats
every signing that way.

Checked: **V**, from a signer's usual computer, once with an open session
and once without.  qms-signer cannot see whether a password was typed; the
ID token's `auth_time` (L3) is the only signal, and a provider could report
it without asking.

### L2. Nothing completes a forced login silently

No desktop Kerberos ticket, device certificate, "stay signed in" option or
passkey without user verification completes a forced login without the
person entering their components.

Why: as L1.

Checked: **V** from the institution's managed computers, and **A**: central
IT gives notice before enabling such features.

### L3. The ID token says when the person logged in

ID tokens carry `auth_time`, the time the person actually authenticated.
After a forced login it is the time of that login.

Why: qms-signer accepts a login only if `auth_time` lies between the
moment the person clicked Sign (less 60 seconds) and now (plus 60
seconds), and applies the signatures within 2 minutes of it.

Checked: **S**: qms-signer refuses a token without `auth_time`, or with one
from before the signing began, and says so.  **V**: the validation test
confirms the value changes with each forced login.

### L4. The reply is bound to this signing

The provider returns the request's `nonce` in the ID token.  qms-signer
uses the signing's intent ID as the nonce, so the provider's signed reply
names this signing and no other.

Checked: **S** (a token with another nonce is refused).

### L5. ID tokens are signed, and the keys are published

ID tokens are signed with an asymmetric algorithm (RS256, PS256, ES256 or
similar), and the signing keys are published at the `jwks_uri` of the
discovery document.  Old keys stay published for a while after rotation.

Why: the signed token is the evidence that the person logged in for the
signing.  qms-signer keeps it with the keys as fetched at that moment, so it
can still be checked after the provider rotates its keys.

Checked: **S** (`none` and symmetric algorithms are refused) and **C**.

### L6. Each person's identifier is unique and never reassigned

The subject identifier (`sub`) names one person, and is never given to
anyone else, even after they leave.

Why: "Each electronic signature shall be unique to one individual and shall
not be reused by, or reassigned to, anyone else" (11.100(a)).  The signer
registry maps each `sub` to one person.

Checked: **A**.  Prefer an opaque identifier (Keycloak's user ID, Entra
ID's `oid` or `sub`) to a username or email address, which can be reused.

### L7. People's identity was verified when their account was issued

Why: "Before an organization establishes, assigns, certifies, or otherwise
sanctions an individual's electronic signature, or any element of such
electronic signature, the organization shall verify the identity of the
individual" (11.100(b)).  The account and its password are elements of the
electronic signature.

Checked: **A** for IT's procedure, and QA verifies identity again when
adding a person to the signer registry (WI-002).

### L8. Each username and password belongs to one person

No shared or generic accounts may sign.

Why: "Maintaining the uniqueness of each combined identification code and
password, such that no two individuals have the same combination of
identification code and password" (11.300(a)).

Checked: **A**.

### L9. Passwords are checked and renewed

Why: "Ensuring that identification code and password issuances are
periodically checked, recalled, or revised (e.g., to cover such events as
password aging)" (11.300(b)).

Checked: **A** (the institution's password policy applies).

### L10. Lost second factors are withdrawn

Why: "Following loss management procedures to electronically deauthorize
lost, stolen, missing, or otherwise potentially compromised tokens, cards,
and other devices that bear or generate identification code or password
information" (11.300(c)).

Checked: **A**.

### L11. Wrong passwords lock the account and are reported

After repeated wrong passwords the login system locks the account for a
time, and reports the attempts to IT security and to the person.

Why: "Use of transaction safeguards to prevent unauthorized use of
passwords and/or identification codes, and to detect and report in an
immediate and urgent manner any attempts at their unauthorized use to the
system security unit, and, as appropriate, to organizational management"
(11.300(d)).  With OIDC and SAML, wrong passwords are typed at the login
system, so qms-signer never sees them.  qms-signer's own lockout covers
only what it sees: a login by the wrong person, and the Forgejo password
method.

Checked: **C** (lockout settings), **V** (five wrong passwords at a forced
login lock the account, and the report arrives), **A** (who receives the
reports, and how fast they act).

### L12. qms-signer is registered as a client

A confidential client for qms-signer, with exactly its callback address
(`https://<signer>/auth/oidc/callback`) as the redirect URI, the `openid`
scope, and PKCE with S256.  It is a client of its own, used only for
signing, so its settings can differ from everyday login.

Checked: **C**.  `qms-signer check-config` reads the discovery document and
keys.

### L13. Two-factor login, if the institution requires it for signing

If signing must use a second factor, the login system reports it in the ID
token (`amr` or `acr`), and qms-signer is configured to require it
(`[auth.oidc] require_amr_any` or `require_acr`).

Checked: **C** and **V**; **S** once configured.

### L14. Clocks agree

The login system's clock is within 60 seconds of qms-signer's (both on
NTP).

Why: L3's check compares `auth_time` with qms-signer's clock.

Checked: **A** and **C**.

### L15. Changes are announced

Central IT tells the qms-signer administrator and QA before changing
anything that affects L1 to L14, so the validation test can be repeated.

Checked: **A**.

## Per product

### Keycloak (tested in Phase 0 and by the end-to-end tests)

- L1: a forced login shows the login form even inside a session.  Inside a
  session, only that session's person can complete it: another person's
  password counts as a failure for the session's user (Phase 0, F8).
- L3: OIDC ID tokens carry `auth_time`, fresh after a forced login and
  unchanged after a silent one.  (Keycloak's SAML `AuthnInstant` is
  different; see M6 and F5.)
- L11: brute-force detection must be switched on in the realm, and the
  `email` event listener tells the person about login errors.  Reports to
  IT security need Keycloak's event store or a SIEM feed.
- L6: use the user ID (a UUID) as `sub`.

### Microsoft Entra ID

- L3: Microsoft's ID-token reference does not list `auth_time`.  Without
  it qms-signer refuses every OIDC login, so an institution on Entra ID
  would use SAML (milestone M6).  The validation test settles which works.

### The Forgejo password method

There is no separate login system: Forgejo checks the password and the
authenticator code.  L1 and L3 do not arise, since the person types the
components into qms-signer's own form.  L6 to L11 apply to Forgejo's local
accounts and its administrators instead, and a Forgejo site admin could
reset a password and sign, so the policy may forbid this method.

## What qms-signer records

For each signature, the record states the login method, the person's
identifier at the login system (`Auth-Subject`), the login time
(`Auth-Time`), and the SHA-256 of the provider's signed reply
(`Auth-Evidence`).  The reply itself, with the provider's keys at that
moment, is kept in qms-signer's evidence store, named by that SHA-256.
