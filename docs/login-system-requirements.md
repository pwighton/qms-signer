# What the login system must do

qms-signer makes each signer log in again at the moment of signing.  With
the institution login (OIDC or SAML), that login happens at the
institution's identity provider, which qms-signer does not control.
Several Part 11 requirements therefore rest on the login system, not on
qms-signer.  This document lists them, says why each is needed, and how it
is checked:

- **V**, a validation test, run before first use and again after any change
  to the login system (WI-003; the validation package's PQ-03);
- **C**, a configuration check, by the qms-signer administrator with
  central IT;
- **A**, the written agreement with central IT (WI-003), for what only IT
  can do or know;
- **S**, enforced by qms-signer itself on every signing.

Quotations are from 21 CFR Part 11 as published in the eCFR on
2026-10-27.

## Requirements

### L1. A forced login asks for the password

When qms-signer asks for a fresh login (OIDC `prompt=login` and
`max_age=0`; SAML `ForceAuthn`), the login page asks for the password even
if the person already has a session.

Why: "each signing shall be executed using all of the electronic signature
components" when signings are not "performed during a single, continuous
period of controlled system access" (11.200(a)(1)(ii)).  qms-signer treats
every signing that way.

Checked: **V**, from a signer's usual computer, once with an open session
and once without.  qms-signer cannot see whether a password was typed; the
login time in the reply (L3) is the only signal, and a provider could
report it without asking.  Keycloak's SAML does (see *Per product*), so
there the validation test is the only evidence.

### L2. Nothing completes a forced login silently

No desktop Kerberos ticket, device certificate, "stay signed in" option or
passkey without user verification completes a forced login without the
person entering their components.

Why: as L1.

Checked: **V** from the institution's managed computers, and **A**: central
IT gives notice before enabling such features.

### L3. The reply says when the person logged in

OIDC ID tokens carry `auth_time`, and SAML assertions `AuthnInstant`: the
time the person actually authenticated.  After a forced login it is the
time of that login.

Why: qms-signer accepts a login only if that time lies between the moment
the person clicked Sign (less 60 seconds) and now (plus 60 seconds), and
applies the signatures within 2 minutes of it.

Checked: **S**: qms-signer refuses a reply without the login time, or with
one from before the signing began, and says so.  **V**: the validation test
confirms the value changes with each forced login, and stays the same after
a login that showed no form.  Where a provider reports the time of its
reply instead, the check passes whatever happened, and only L1's
validation shows that the password was asked for.

### L4. The reply is bound to this signing

OIDC: the provider returns the request's `nonce` in the ID token, and
qms-signer uses the signing's intent ID as the nonce.  SAML: the request's
ID carries the intent ID, and the provider's Response names it
(`InResponseTo`).  Either way the provider's signed reply names this
signing and no other.

Checked: **S** (a token with another nonce, or a Response to another
request or to none, is refused; each SAML assertion is accepted once).

### L5. Replies are signed, and the keys are published

OIDC: ID tokens are signed with an asymmetric algorithm (RS256, PS256,
ES256 or similar), and the signing keys are published at the `jwks_uri` of
the discovery document.  Old keys stay published for a while after
rotation.  SAML: assertions are signed, and the signing certificate is in
the provider's metadata.

Why: the signed reply is the evidence that the person logged in for the
signing.  It is kept in the QMS repository with the signature, and anyone
with the repository can check it (L16 says with which keys).

Checked: **S** (OIDC: `none` and symmetric algorithms are refused; SAML:
an unsigned assertion, or one signed with a key not in the metadata, is
refused) and **C**.

### L6. Each person's identifier is unique and never reassigned

The identifier qms-signer recognises a person by (OIDC `sub`; SAML a
persistent NameID or a stable attribute) names one person, and is never
given to anyone else, even after they leave.

Why: "Each electronic signature shall be unique to one individual and shall
not be reused by, or reassigned to, anyone else" (11.100(a)).  The signer
registry maps each identifier to one person.

Checked: **A**.  Prefer an opaque identifier (Keycloak's user ID, Entra
ID's `oid` or `sub`) to a username or email address, which can be reused.
With SAML, a transient NameID is refused.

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

OIDC: a confidential client for qms-signer, with exactly its callback
address (`https://<signer>/auth/oidc/callback`) as the redirect URI, the
`openid` scope, and PKCE with S256.  SAML: a service provider with
qms-signer's entity ID, its assertion consumer service
(`https://<signer>/auth/saml/acs`, HTTP-POST) as the only one, signed
assertions, and the persistent NameID or the agreed attribute released.
Either way it is a client of its own, used only for signing, so its
settings can differ from everyday login.

For SAML, central IT can import qms-signer's own metadata, which states
the entity ID, the assertion consumer service and what qms-signer asks
for, from `https://<signer>/auth/saml/metadata`.

Checked: **C**.  `qms-signer check-config` reads the discovery document and
keys, or the SAML metadata.

### L13. Two-factor login, if the institution requires it for signing

If signing must use a second factor, the login system reports it (OIDC
`amr` or `acr`; SAML the `AuthnContextClassRef`), and qms-signer is
configured to require it (`[auth.oidc] require_amr_any` or `require_acr`;
`[auth.saml] require_authn_context`).

Checked: **C** and **V**; **S** once configured.

### L14. Clocks agree

The login system's clock is within 60 seconds of qms-signer's (both on
NTP).

Why: L3's check compares the login time with qms-signer's clock.

Checked: **A** and **C**.

### L15. Changes are announced

Central IT tells the qms-signer administrator and QA before changing
anything that affects L1 to L14, L16 or L17, so the validation test can be
repeated.  A routine change of signing keys needs no notice (L16).

Checked: **A**.

### L16. The confirmer can fetch the published keys

A signature made with the institution login counts only once a second
party, the confirmer, has recorded the key that signed the login system's
reply.  The confirmer is a small program run by the administrator of the
git server (Forgejo), not by whoever runs qms-signer.  It fetches the keys
itself, over HTTPS, from the login system: for OIDC the discovery document
(`<issuer>/.well-known/openid-configuration`) and the `jwks_uri` it names;
for SAML the metadata address.  So:

- those addresses are reachable from the confirmer's machine, with a TLS
  certificate its system trusts;
- the issuer (OIDC) or the entity ID and metadata address (SAML), and the
  name the login system knows qms-signer by, are the ones in the signing
  policy's `login_systems`.  If central IT changes any of them, the policy
  must change first, by a signed pull request;
- a key stays published for at least 30 minutes after it last signed a
  reply.  The confirmer is asked at once, then 2 and 10 minutes later, so
  a key withdrawn sooner might never be confirmed, and the signatures made
  with it would not count.  Providers normally publish a retired key for
  days.

Why: whoever runs qms-signer holds its signing key and could otherwise
write a signature record, and a login reply to match, signed with a key of
their own.  With the confirmer, the reply must verify with a key the login
system itself published, as seen by someone else.  Use of a signature by
anyone but its owner then "requires collaboration of two or more
individuals" (11.200(a)(3)).

A change of signing keys at the login system needs nothing from anyone:
the first signing with the new key waits a few minutes for its
confirmation, and QA gets an email saying that a new key was confirmed.
An email QA did not expect is worth a question to central IT.

Checked: **S** (a reply that verifies with no published key is never
confirmed, and QA is alerted), **C** (`qms-signer check-config` compares
the configuration with the policy) and **V** (PQ-01: the first signature
by each method waits, then counts).

### L17. The reply holds only what the institute accepts in its record

The login system's reply is stored whole and unchanged, in the QMS
repository, for as long as the repository is kept.  Everyone who can read
the repository can read it, and it goes into every archive.  It cannot be
trimmed, at signing or later: a changed reply no longer matches the login
system's signature, and the signatures made at that login stop counting.

So what the reply holds is decided at the login system.  Typically:

- an OIDC ID token holds the issuer, the person's identifier (`sub`),
  qms-signer's client ID, the times of the login and of the token, the
  intent ID, and a session ID; and often, depending on the client's
  scopes and mappers, the person's name, username and email address;
- a SAML Response holds the NameID and whichever attributes the provider
  releases to qms-signer: at a university often the name, email address,
  affiliation and entitlements.

qms-signer needs the person's identifier (L6) and the login time (L3), and
the second-factor claim if L13 applies.  Before the first real signature,
the institute reads what its login system actually sends (PQ-03, step 6)
and decides whether it accepts each item in a permanent record.  If not,
central IT narrows what is released to qms-signer's client, which is a
client of its own for this reason among others (L12), and the test is
repeated.

Why: the record is permanent and shared, and may hold personal data the
institute has no reason to keep (data minimisation, for example under the
GDPR, Article 5(1)(c)).

Checked: **V** (PQ-03, step 6) and **C**, with central IT, at registration
and after any change to the client.

## Per product

### Keycloak (tested in Phase 0 and by the end-to-end tests)

- L1: a forced login shows the login form even inside a session.  Inside a
  session, only that session's person can complete it: another person's
  password counts as a failure for the session's user (Phase 0, F8).
- L3: OIDC ID tokens carry `auth_time`, fresh after a forced login and
  unchanged after a silent one.  SAML is different: Keycloak 26.8 sets
  `AuthnInstant` to the time of its reply, even after a silent single
  sign-on (Phase 0, F5).  So with Keycloak's SAML the login-time check
  passes whether or not a form was shown, and the stored Response cannot
  show an auditor that a password was typed.  What forces the login is
  Keycloak honouring `ForceAuthn`, which it does (Phase 0, and the
  end-to-end tests).  Where a provider offers both, prefer OIDC.
- L6 with SAML: Keycloak creates a persistent NameID only at a person's
  first SAML login, too late to enrol people in advance (F3).  The demo
  instead sends the user ID as the attribute `kc_user_id`, with a
  "User Property" mapper on the SAML client, and the registry names that.
- L11: brute-force detection must be switched on in the realm, and the
  `email` event listener tells the person about login errors.  Reports to
  IT security need Keycloak's event store or a SIEM feed.
- L6: use the user ID (a UUID) as `sub`.

### Microsoft Entra ID

- L3: Microsoft's ID-token reference does not list `auth_time`.  Without
  it qms-signer refuses every OIDC login, so an institution on Entra ID
  would use SAML.  The validation test settles which works, and whether
  `AuthnInstant` is the time of the login.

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
(`Auth-Evidence`).  The reply itself (the OIDC ID token, or the SAML
Response) is kept in the repository, whole, under the tag `ev/` and that
SHA-256, together with the intent: the record of exactly what the person
asked to sign.  The key that signed the reply is kept in the repository
too, in the confirmer's record of it, under a tag starting `loginkey/`.
`qms-verify` checks every signature's login from these.  qms-signer also
keeps a copy of each reply on its server, with the keys or metadata as it
fetched them; nothing is checked from that copy.
