# Phase 0: environment findings

Date: 2026-10-28.  Plan:
`20261028-forgejo-reauth-to-approve-via-signing-service--implementation-plan.md`,
*Phase 0*.  The checks are scripts in `spike/`; *Re-running the checks*,
below, says how to run them.

## Summary

- **Rootless Docker fails** in the sandbox, as expected.  Development uses
  native mode; `docker compose` is confirmed by the user's runs.
- **Every component runs natively** at its pinned version.  Keycloak needs
  a user-space JDK 25.
- **Every Forgejo fact the design plan relies on holds on 16.0.6**, with
  one correction: the API tag list does show tags that point at file
  content (F6).
- **Keycloak** forces a fresh login for OIDC (`prompt=login`, `max_age=0`)
  and for SAML (ForceAuthn), and the public/internal address split works
  for Forgejo, Authlib and pysaml2.  But Keycloak's SAML `AuthnInstant` is
  not evidence of a fresh login (F5).
- **The TSA** runs with the file signer and the demo chain, and
  `openssl ts -verify -attime` accepts its tokens.
- Findings F5 to F12 below are proposals for the plans; nothing has been
  changed in them.

## Pinned versions

The newest release published at least two weeks before 2026-10-28, that is
on or before 2026-10-14.  Image digests are in `demo/.env`.

| Component | Version | Released | Plan said | Native download |
|---|---|---|---|---|
| Forgejo | 16.0.6 | 2026-10-12 | v16.0.x | `forgejo-16.0.6-linux-amd64`, sha256 checked |
| Keycloak | 26.8.1 | 2026-10-13 | 26.8.1 | `keycloak-26.8.1.zip`, sha1 checked |
| JDK for Keycloak | Temurin 25.0.4.1+1 | 2026-08-19 | to confirm | Adoptium tarball, sha256 checked |
| timestamp-server | v2.1.4 | 2026-10-07 | v2.1.x or v2.2.0 | `timestamp-server-linux-amd64`, sha256 checked |
| Mailpit | v1.31.5 | 2026-10-11 | v1.32.0 (too new) | `mailpit-linux-amd64.tar.gz`, GitHub digest checked |
| Python base image | 3.12.15-slim-trixie | 2026-09-30 | 3.12-slim | n/a (native uses system 3.12.3) |
| xmlsec1 (native only) | 1.3.12 | conda-forge | system package | conda-forge `xmlsec` |

Notes:
- Forgejo v17.0.0 (2026-10-15) is a day too new.  v16.0.7 (2026-10-26)
  fixes security issues in Actions and in the package registry; the demo
  turns both off.
- **Forgejo moved to 17.0.2 on 2026-12-16** (released 2026-11-18, the
  newest release at least two weeks old).  M8 needs Actions, and the 16
  series has had no release since 16.0.7.  On 17.0.2,
  `spike/forgejo_facts.py` reports no failures, the tests pass (385, and
  the 22 end-to-end tests against the native demo), and
  `spike/forgejo_actions.py` passes with forgejo-runner 13.3.0 (released
  2026-12-01).  The compose image is
  `codeberg.org/forgejo/forgejo:17.0.2-rootless`, pinned by digest in
  `demo/.env`; it has not been run in the sandbox.
- Downloads are in `~/.local/opt/<name>-<version>/`, the archives in
  `~/.local/opt/downloads/`.
- Python packages were installed at their latest versions for the spike.
  M1 pins them.

## The sandbox

- No Docker daemon.  `dockerd-rootless.sh` stops with "failed to setup
  UID/GID map: ... open /etc/subuid: no such file or directory".  Adding
  `/etc/subuid` would not help: `newuidmap` is setuid but owned by
  `nobody`, and the sandbox sets "no new privileges", so only one user ID
  could be mapped.
- System Python 3.12.3 has no `ensurepip`.  The venv is made with
  `--without-pip`, and pip is bootstrapped with `get-pip.py`.
- System Java 21 cannot start Keycloak ("Error loading java.security
  file"), and Keycloak 26.8 needs Java 25 anyway.
- `xmlsec1` is not installed; native mode uses conda-forge's build in
  `~/.local/opt/xmlsec1-env/`.  The container image installs Debian's.
- Two `openssl` builds: 3.0.17 (miniconda, first on `PATH`) and 3.0.13
  (`/usr/bin`).  The timestamp checks pass with both.
- `*.localhost` names resolve to `::1` only.  Native services that a
  browser reaches by a `*.localhost` name must listen on `::1`.  Keycloak
  listened on `::1`; Forgejo on `127.0.0.1` as `localhost`.
- The webhook test used the private address `172.17.0.1` (the idle
  `docker0` bridge), so nothing listened on the LAN.

## Results

### Item 1: rootless Docker

Fails (above).  Native mode is the development environment.

### Item 2: native mode

Forgejo, Keycloak (with the JDK 25 above), timestamp-server and Mailpit
each start and answer on their ports.

### Item 3: Forgejo facts, re-asserted on 16.0.6

`spike/forgejo_facts.py`: 0 failures.

| Fact | Result |
|---|---|
| Blob tags are accepted | Yes |
| Blob tags are absent from the web tag page | Yes |
| Blob tags are absent from the API tag list | **No**: `GET /tags` lists them (F6) |
| `/git/refs` lists blob tags | Yes |
| `GET /git/tags/<sha>` for a blob tag | Fails (400), as the plan says |
| A writer cannot create or delete a protected `sig/*` tag, even nested | Yes |
| The allowlisted bot can create one, and push a deleted one back | Yes |
| A site admin not on the tag allowlist cannot delete one by git push | Yes; `DELETE /tags/<name>` gives 404 for blob tags |
| After the admin lifts the protection, they can delete it | Yes |
| `pull_request` opened and `synchronized` webhooks are delivered | Yes, HMAC checks |
| The required status gates merging | Yes: pending, missing on a new head |
| `BlockOnOutdatedBranch` blocks a PR behind `main` | Yes |
| Merge allowlist: a writer outside it cannot merge | Yes |
| Token-as-password probe: `Bearer <password>` is refused | Yes (401) |
| A token is accepted in the Basic password slot | Yes, including `<token>:x-oauth-basic` and `<token>:` (empty) |
| With TOTP enrolled, a password without a code is refused | Yes |
| With TOTP enrolled, a token in the password slot skips TOTP | Yes (the reason for the probe) |
| The email address is accepted as the Basic username | Yes (the plan's `@` rule is needed) |
| A user with a WebAuthn key is refused Basic auth | Yes |
| `GET /api/v1/user` returns `source_id` | Yes (0 for local accounts) |

### Item 4: new facts

| Fact | Result |
|---|---|
| The bot can push a commit to a PR branch, and a `synchronized` webhook follows | Yes |
| A Keycloak login links to a pre-created account (`ACCOUNT_LINKING=auto`, `USERNAME=preferred_username`) | Yes; no second account.  Username and email both matched, so which one linked is not shown |
| `force_merge` past a failing status: QA (writer) | Refused |
| `force_merge`: site admin not on the merge allowlist | Refused: "User not allowed to merge PR" (F7) |
| `force_merge`: site admin on the allowlist | Merged |
| Webhooks reach a private address with `ALLOWED_HOST_LIST=private` | Yes |

### Item 5: Keycloak

`spike/kc_oidc_check.py`, `spike/kc_saml_check.py` and
`spike/authlib_split_check.py`: all pass except the SAML line explained in
F5.

- **Fixed user IDs** given at realm creation are kept, so the registry can
  name people's Keycloak IDs before their first login.
- **Address split.**  With `--hostname=http://keycloak.localhost:8080` and
  `--hostname-backchannel-dynamic=true`, discovery fetched at the internal
  address gives the public issuer and authorization endpoint, and the
  internal token and JWKS endpoints.  ID tokens carry the public issuer.
  Forgejo's OAuth2 client, Authlib and pysaml2 all work with this.
- **OIDC.**  Without `prompt=login`, an SSO session answers silently with
  the old `auth_time`.  With `prompt=login` and `max_age=0`, the form is
  shown and `auth_time` is fresh; `max_age=0` alone does the same.
- **Authlib** never compares `auth_time` with `max_age`: it accepted an
  hour-old `auth_time` with `max_age=0`.  The design plan's own check is
  needed.  `authlib.jose` is deprecated; the service should validate ID
  tokens with `joserfc`.
- **SAML.**  ForceAuthn shows the form and gives a fresh `AuthnInstant`.
  The `kc_user_id` attribute carries the fixed user ID, and the persistent
  NameID is stable across logins.  pysaml2 accepts a replayed response, so
  the design plan's replay cache is needed.
- **Lockout.**  After 5 wrong passwords the right one is refused.  Keycloak
  emails the user once per failed attempt (6 emails), as the plan's risk
  list expected.
- **Wrong person** (F8): inside an existing Keycloak session, the forced
  login accepts only that session's user.

### Item 6: TSA

`spike/tsa_check.sh`, with both `openssl` builds: a token verifies, also
with `-attime <genTime>`; it fails at a time after the TSA certificate
expires, over different bytes, and against an untrusted root.
`demo/tsa/make-demo-ca.sh` makes the chain (critical `timeStamping` usage)
and does nothing if the chain already exists.

## Findings for the plans (proposals only)

The implementation plan's F1 to F4 stand.  New:

- **F5. Keycloak's SAML AuthnInstant does not show a fresh login.**  On a
  silent SSO login (no form shown), Keycloak 26.8.1 sets `AuthnInstant` to
  the time of the response, not of the login.  So the AuthnInstant check
  passes whether or not the person typed a password, and the stored SAML
  response cannot show an auditor that they did.  What forces the login is
  Keycloak honouring ForceAuthn, which it does.  Proposal for the design
  plan: say the AuthnInstant check is necessary but not sufficient;
  validate for each identity provider that ForceAuthn really shows a
  login; prefer OIDC where the provider offers both, since `auth_time` is
  the real login time.
- **F6. The API tag list includes blob tags.**  `GET /repos/.../tags`
  lists them, with a `commit` field whose `sha` is the blob ID; only the
  web tag page leaves them out.  Proposal: correct the design plan's
  wording (*Effects on other files*, Section 5.6 item 4), and never read
  signatures from `GET /tags` (the plan reads them from git already).
- **F7. Force merge needs the merge allowlist first.**  Forgejo checks the
  allowlist before branch protection (`services/pull/check.go:81`), so a
  site admin must add themselves to it before force-merging.  The tamper
  script does this.  From the source (not tested): a repository admin,
  such as an organization owner, can also force-merge unless the rule sets
  `apply_to_admins`.  The design plan's checklist already sets Apply to
  administrators; what remains is to test it (design plan,
  *Verification*).
- **F8. A wrong person at the forced login is caught by Keycloak first.**
  Inside an existing Keycloak session, the forced login accepts only that
  session's user.  Another person's password counts as a failure for the
  session's user, who gets the "Login error" email; qms-signer never sees
  it.  In a browser without a Keycloak session, anyone can log in, so the
  service's `sub` comparison is still needed.  Proposal: DEMO.md Scenario
  3 "Wrong person" shows both: first in Bob's browser (Keycloak refuses,
  Bob gets an email), then after Bob logs out of Keycloak but not Forgejo
  (the service refuses and alerts QA and security).
- **F9. Native mode cookie names.**  Forgejo 16 names its cookies
  `session`, `persistent` and `lang`.  Cookies are not separated by port,
  and Flask's default cookie is also `session`, so qms-signer sets its own
  name (`qms_signer_session`).
- **F10. Keycloak marks its login cookies Secure even over HTTP.**
  Browsers accept Secure cookies on `localhost` names, but Python's cookie
  jar does not; the end-to-end tests patch it
  (`allow_secure_cookies_on_localhost` in `spike/kc_oidc_check.py`).  Not
  tried in a real browser here: the user's first compose run confirms it.
- **F11. Forgejo 16 web forms carry no CSRF token, and its API does not
  accept the web session cookie** ("token is required").  This affects
  only test helpers; the service uses OAuth2 tokens.
- **F12. Versions differ from the plan's guesses:** Mailpit v1.31.5 and
  timestamp-server v2.1.4, because the versions it named are less than two
  weeks old.

## Re-running the checks

The spike's state is in the session scratchpad and can be thrown away.  To
repeat on a fresh machine:

1. Start the components (each in its own terminal):
   - TSA: `demo/tsa/make-demo-ca.sh <dir>`, then `timestamp-server serve
     --host 127.0.0.1 --port 3004 --timestamp-signer file
     --file-signer-key-path <dir>/tsa-key.pem --file-signer-passwd "$(cat
     <dir>/tsa-key.passwd)" --certificate-chain-path <dir>/chain.pem
     --disable-ntp-monitoring`;
   - Mailpit: `mailpit --listen 127.0.0.1:8025 --smtp 127.0.0.1:1025`;
   - Keycloak: `JAVA_HOME=<jdk25> KC_BOOTSTRAP_ADMIN_USERNAME=kc-admin
     KC_BOOTSTRAP_ADMIN_PASSWORD=... kc.sh start-dev --http-host=::1
     --http-port=8080 --hostname=http://keycloak.localhost:8080
     --hostname-backchannel-dynamic=true`;
   - Forgejo: an `app.ini` with the settings in the plan's *Forgejo*
     section, `ALLOWED_HOST_LIST = private,loopback`, Actions and packages
     off; `forgejo migrate`, `forgejo admin user create --admin`, then
     `forgejo web`.
2. Run, from `spike/`:
   - `tsa_check.sh http://127.0.0.1:3004/api/v1/timestamp <dir> [openssl]`
   - `kc_realm.py 'http://[::1]:8080' kc-admin <password>`
   - `kc_oidc_check.py http://keycloak.localhost:8080 'http://[::1]:8080'
     http://127.0.0.1:8025`
   - `kc_saml_check.py 'http://[::1]:8080' <xmlsec1>`
   - `authlib_split_check.py 'http://[::1]:8080'`
   - `forgejo_facts.py http://localhost:3000 qms-admin <password>
     <forgejo.db> <private IP>` on a fresh Forgejo
   - `forgejo admin auth add-oauth --name keycloak --provider
     openidConnect --key forgejo --secret forgejo-secret
     --auto-discover-url
     'http://[::1]:8080/realms/demo/.well-known/openid-configuration'`,
     then `forgejo_kc_link.py http://localhost:3000 qms-admin <password>
     <forgejo.db>`

D1 replaces these steps with `demo/native/` and the setup step.
