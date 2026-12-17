# The qms-signer demo

`DEMO.md` is the walkthrough: four scenarios, from the first release to
the auditor's view, with what to click and what to expect.  This file says
how to run the demo and what it is made of.

People sign with the institution login: on the signing page they tick the
rows and click "Sign the ticked rows", then "Login (OIDC)" or "Login
(SAML)", and Keycloak asks for their password again even though they are
logged in.  The "Forgejo password" method is tested with local Forgejo
accounts (`tests/e2e/test_m4_password.py`, native mode only).

What you get: a Forgejo with the obs-qms repository, whose `main` holds
only the `.qms/` files (the genesis commit), and pull request #1, "First
release of the QMS", holding QM-001 and SOP-001 to SOP-016.  People log in
to Forgejo through Keycloak, the demo's "institution login".

| Person | Login | Password | Role in the demo |
|---|---|---|---|
| Alice Smith | alice | alice-demo | Author |
| Bob Jones | bob | bob-demo | Approver (director) |
| Carol Diaz | carol | carol-demo | QA Representative; the only one who may merge |
| Dave Lee | dave | dave-demo | Approver of SOPs (a substitute for Bob) |
| Mallory Grey | mallory | mallory-demo | Write access, no signing rights |

Forgejo's site admin is `qms-admin` / `qms-admin-demo`, a local account
used only by setup and the tamper scripts.  `qms-auditor` administers
obs-qms only, and its read-only token lets qms-signer check Forgejo's
settings weekly.  All passwords and secrets here and in `.env` are for the
demo only.

**The confirmer.**  A signature made with the institution login counts
only once the key Keycloak signed its reply with has been confirmed
(`README.md`, The signing service).  The demo runs the confirmer as it
would run in production: the private repository
`demo-institute/qms-confirm` holds its workflow, and a Forgejo Actions
runner (the `runner` service) runs it.  So the first signature by OIDC,
and the first by SAML, show as *waiting* for up to half a minute, and
Carol gets an email in Mailpit saying that the login system's signing key
was confirmed.  Later signatures count at once.  In the demo one setup
step creates both the service's key and the confirmer's; a real
installation keeps them with different people.

**Wrong passwords at Keycloak.**  With institution login the password is
typed at Keycloak, so qms-signer never sees a wrong one.  Keycloak handles
them: after 5 wrong passwords it locks the account for a minute (longer if
it happens again) and emails the person after each one.  While locked, it
still says only "Invalid username or password".  qms-signer's own lockout
covers the Forgejo password method and logins by the wrong person.

## With Docker

From this folder:

```
docker compose up -d
docker compose logs -f setup      # wait for "setup: done"
```

Then open http://forgejo.localhost:3000 and log in with "Sign in with
keycloak".  Within about 15 seconds pull request #1 shows the
`qms/signatures` status ("0 of 51 signatures") and a comment from qms-bot
with a Sign link for each row.  A Sign link opens the signing service,
http://signer.localhost:8000; the first time, Forgejo asks you to authorize
qms-signer.  Mailpit, which catches every email, is at
http://mail.localhost:8025; Keycloak at http://keycloak.localhost:8080.
`docker compose down -v` deletes everything.

After changing the code, `docker compose up -d --build` rebuilds the image.

`scripts/` holds the helpers (each says more in its first lines):

| Script | What it does |
|---|---|
| `reset.sh` | Deletes the demo and starts a fresh one |
| `smoke.sh` | Runs the end-to-end tests against the demo; `--fresh` resets it first |
| `verify.sh` | Runs `qms-verify` on a fresh clone of the repository |
| `tamper-force-merge.sh` | As the site administrator, merges an unsigned change into `main` |
| `tamper-revert.sh` | As Carol, opens the pull request that undoes it |
| `tamper-delete-tag.sh` | As the site administrator, deletes a signature tag |

They act on the compose demo, or on native mode with `QMS_DEMO=native`.

The end-to-end tests follow the walkthrough.  They sign and merge, so they
need a fresh demo, and they need the development installation
(`../README.md`, Tests):

```
scripts/smoke.sh --fresh
```

This is the same as `reset.sh` followed by, from the qms-signer folder:

```
docker compose -f demo/docker-compose.yml cp setup:/state/pins.toml /tmp/pins.toml
QMS_DEMO=compose QMS_DEMO_PINS=/tmp/pins.toml \
    .venv/bin/python -m pytest -q tests/e2e -m demo
```

The tests verify the result on this machine, and Bob signs by SAML,
so the `xmlsec1` program must be installed here (`sudo apt install xmlsec1`
on Debian or Ubuntu); without it they stop before anything is signed.

Four of them click through in Chromium; for those, install the browser
extra and Chromium once (`README.md`, Tests), or they are skipped.

The operations and audit tools run inside the `signer-web` container (from
this folder; `qs` is just shorthand):

```
alias qs='docker compose exec signer-web qms-signer --config /state/config.toml'
qs audit-verify                       # the audit log against its anchors
qs forgejo-audit                      # Forgejo's settings
qs audit-report --pr 1 -o /tmp/pack   # the audit pack for pull request #1
docker compose cp signer-web:/tmp/pack ./pack
qs export /tmp/archive                # an archive; see its VERIFY.md
docker compose cp signer-web:/tmp/archive ./archive
```

## Without Docker (native mode)

Needs the components downloaded in Phase 0 under `~/.local/opt`
(`docs/phase0.md`).  From the qms-signer folder:

```
.venv/bin/honcho -f demo/native/Procfile -d . start    # in one terminal
demo/native/setup.sh                                   # in another
QMS_DEMO=native .venv/bin/python -m pytest -q tests/e2e -m demo
```

Everything is on `localhost`: Forgejo on port 3000, Keycloak 8080, the
signing service 8000, Mailpit 8025, the TSA 3004.  Stop with Ctrl-C;
`demo/native/reset.sh` deletes the state.  The signing service waits for
the setup step before it starts.

To run native mode beside the compose demo, move every port with
`QMS_NATIVE_PORT_OFFSET` (10000 puts Forgejo on 13000), set the same way
for all three commands, and give the tests the addresses from `env.sh`:

```
export QMS_NATIVE_PORT_OFFSET=10000
.venv/bin/honcho -f demo/native/Procfile -d . start    # in one terminal
demo/native/setup.sh                                   # in another
(source demo/native/env.sh &&
 QMS_DEMO=native .venv/bin/python -m pytest -q tests/e2e -m demo)
```

## What the setup step does

`python -m demo.seed` (in the `setup` container, or `demo/native/setup.sh`):

1. waits for Forgejo, Keycloak and the TSA;
2. creates the Forgejo accounts and the bot's token;
3. creates the organization `demo-institute`, the repository `obs-qms`
   and the teams `writers`, `qa` and `bots`;
4. generates the service's SSH signing key;
5. pushes `main` with the `.qms/` files (policy, signer registry with each
   person's Forgejo account number and Keycloak ID, the service key, the
   TSA root): the genesis commit;
6. pushes `first-release` with the 17 documents from `obs-qms.bundle`
   (obs-qms at 3783d21), each Document Control table converted to the list
   and revision 1 filled in, and opens pull request #1 as Alice;
7. protects the `sig/`, `ts/` and `audit/` tags (only the bot) and `main`
   (status `qms/signatures`, up to date, only `qa` merges);
8. adds the webhook and the OAuth2 application for the signing service;
9. writes qms-signer's `config.toml` and the genesis `pins.toml`.

The signing service (`signer-web` and `signer-worker`) then starts and reads
that configuration.

It is safe to run twice: a marker file makes the second run stop at once.
