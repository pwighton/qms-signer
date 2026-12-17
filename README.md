# qms-signer

Part 11 electronic signatures for a QMS kept in git and Forgejo.  How it
is built is described in the Design Specification,
`docs/validation/ds.md`.

Status: milestones M1 to M7 and D1: the verifier, the checks of `main`,
the demo infrastructure (`demo/README.md`), the signing service with the
institution login by OIDC or SAML and the "Forgejo password" method, and
the operations and audit tools.  What the institution's login system must
do, and how each requirement is checked:
`docs/login-system-requirements.md`.  Installing on a server:
`deploy/README.md`.  Validating under SOP-004: `docs/validation/`.
Work instruction templates for an institute using the obs-qms SOPs:
`docs/work-instructions/` (W1, drafts awaiting review).

## Setup

System Python 3.12 has no `ensurepip` in the development sandbox, so:

```
python3.12 -m venv --without-pip .venv
.venv/bin/python -I get-pip.py
.venv/bin/pip install --uploaded-prior-to 2026-10-15T00:00:00Z \
    -e '.[service,saml,dev]'
```

`--uploaded-prior-to` keeps indirect dependencies, like the direct ones in
`pyproject.toml`, to releases at least two weeks old.  The verifier alone
needs only `-e '.[dev]'`, or `-e '.[saml,dev]'` to check signatures made
after a SAML login.  SAML (the `saml` extra, pysaml2) also needs the
`xmlsec1` program; without it, the SAML tests are skipped.  The
development sandbox has none on `PATH` and uses conda-forge's build in
`~/.local/opt/xmlsec1-env/` (`docs/phase0.md`); `QMS_XMLSEC1` names
another.

The verifier also needs `git`, `ssh-keygen` and `openssl` on `PATH`
(tested with git 2.43, OpenSSH 9.6 and OpenSSL 3.0); `QMS_GIT`,
`QMS_SSH_KEYGEN` and `QMS_OPENSSL` override them.

## Use

```
qms-verify ref [REV]            every controlled document at REV
qms-verify tag TAG              one signature tag
qms-verify report [REV]         the signature report (--doc, --history, -o)
qms-verify fill PATH            write the Approvals table from signatures
qms-verify clear PATH           blank the Name and Signature/Date cells
qms-verify trust [REV]          the chain of changes to the .qms/ files
qms-verify trust --init [REV]   genesis pins for the .qms/ files at REV
```

Common options: `--repo PATH`, `--json`, and `--pins FILE` (or the
`QMS_VERIFY_PINS` variable) naming the genesis pins.  `ref --signatures-only`
skips the Approvals table check, as on a pull request still collecting
signatures.  Exit status: 0 when everything checks out, 1 when something
does not, 2 for usage or configuration errors.

The pins are the genesis commit and the blob IDs of the four `.qms/` files,
as approved in the genesis record; keep the file outside the repository.
From there the verifier believes a change to a `.qms/` file only if it was
signed under the versions in force before it.  `--trust-history` trusts the
ref's own history instead, for development only, and says so.

The report is Markdown (or JSON); any Markdown tool can convert it, and
qms-signer itself never calls one.

## The signing service

```
qms-signer serve [--bind ADDR] [--workers N]   the web app (gunicorn)
qms-signer worker [--once]                     sweeps, checks, housekeeping
qms-signer check-config                        read and check the config
qms-signer audit-verify                        the audit log against anchors
qms-signer anchor                              anchor the audit log now
qms-signer forgejo-audit [--token-file F]      check Forgejo's settings
qms-signer audit-report --doc|--pr|... -o DIR  the audit pack
qms-signer export DIR [--repo R] [--image F]   an archive (all, or --repo)
qms-signer backup [FOLDER]                     back up the service's state
qms-signer unlock USERNAME                     end a signing lockout
qms-signer confirm-keys                        ask the confirmer again
qms-signer verifier-packages DIR               SAML packages for archives
```

All of them read `--config FILE`, `QMS_SIGNER_CONFIG`, or
`/etc/qms-signer/config.toml` (the demo's setup step writes one;
`deploy/config.example.toml` explains the sections).  The worker checks
every open pull request into the controlled branch: the `qms/signatures`
status and, when the state changes, a bot comment with a Sign link per row;
once every row is signed it fills in the Approvals tables in one commit.  It
also checks the controlled branch and the signature tags, pushes back a
deleted tag, and emails QA (and security, for tags) when what it finds
changes.

The web app identifies people through Forgejo and shows each pull
request's signing page.  A person ticks the rows to sign and logs in
again, by one of the methods switched on in `[auth] enabled` and allowed
by the policy:
- `oidc`: a forced login at the institution's OpenID Connect provider
  (`[auth.oidc]`), whose signed ID token is bound to the signing by its
  nonce;
- `saml`: a forced login (`ForceAuthn`) at the institution's SAML identity
  provider (`[auth.saml]`), whose signed Response is bound to the signing
  by the request it answers;
- `forgejo`: the Forgejo username, password and authenticator code.

With `oidc` and `saml`, the provider's signed reply goes into the
repository with the signatures (a tag `ev/<SHA-256>`), and the signature
counts only once the key that signed the reply has a confirmation (a tag
`loginkey/...`).  Confirmations are made by a second program, the
confirmer:

```
qms-confirm --repo-url URL --pins FILE --key KEY --tsa URL --reply HASH
```

It is run by the forge's administrator, in a Forgejo Actions workflow
(`deploy/confirm/confirm.yml`) that the service's bot can start but not
read or change, with a key the service's administrator never holds.  It
fetches the keys the login system publishes and records the one that
verifies the reply.  Whoever runs the service therefore cannot sign as
someone else alone: a reply signed with a key of their own is never
confirmed.  `qms-verify` checks all of this from the repository.

The service then creates the signed, timestamped tags, pushes them
atomically, checks them with the verifier, and emails a receipt (copied to
QA).  Every step is in the hash-chained audit log; five failed logins
within 15 minutes, or a login by someone else, alert QA and security.
`/enroll` shows a person the identity values QA needs for the registry.

Housekeeping, which the worker does when its settings say it is due, each
time emailing QA: anchoring the audit log's latest fingerprint in a signed,
timestamped `audit/<date>` tag (`[audit]`, at most daily and only after new
entries by default); checking Forgejo's settings against the checklist
(`docs/validation/ds.md`, Section 12; `[forgejo_audit]`, weekly when it has
a read-only token of an account that administers the repositories); and
backing up the database, evidence and mirrors (`[backup]`, daily).  For
audits: `audit-report` writes the audit pack (signatures with their login
evidence checked again, the whole log's chain, the log extract), and
`export` an archive that can be checked without qms-signer (for SAML
logins it carries pysaml2's package files, from `verifier-packages`).

## Tests

```
.venv/bin/python -m pytest -q
```

They need no network: the TSA is `openssl ts -reply` on a local port, with
the key and chain from `demo/tsa/make-demo-ca.sh`, SSH keys are made per
test session, and the service's tests use a small fake of Forgejo's API
(`tests/support/fake_forgejo.py`) with a bare git repository.  The
end-to-end tests in `tests/e2e` need a running demo (`demo/README.md`).
Those in `tests/e2e/test_browser.py` click through in Chromium; they need
the browser extra and Chromium once:

```
.venv/bin/pip install --uploaded-prior-to 2026-10-15T00:00:00Z \
    -e '.[service,saml,dev,browser]'
.venv/bin/playwright install chromium
```

Without them, those tests are skipped.
