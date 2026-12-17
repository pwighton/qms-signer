# Installing and running qms-signer

This guide is for the person who installs and looks after qms-signer.  It
assumes you are comfortable with a Linux server, `sudo`, systemd and
nginx, but know nothing yet about qms-signer, Forgejo's administration or
21 CFR Part 11.  A Forgejo administrator, central IT and QA each take part
at a few points; those steps say so.

The guide has three parts, and a section for the Forgejo administrator
between the first two:

1. **Install qms-signer.**  At the end it is running but looks after no
   repository yet.  People can log in and enrol as signers; nothing can be
   signed.
   - **The confirmer,** a small second program that the Forgejo
     administrator installs and looks after.  It must exist before the
     genesis record is signed, because its public key goes into it.
2. **Add a repository,** once QA has finished the signer registry and the
   repository's genesis record is signed.  Repeat it for each repository
   qms-signer should look after.
3. **Day to day:** logs, what qms-signer does on its own, backups,
   restoring and upgrading.

The parts follow the order in which an institute starts using
qms-signer.  It is installed first, so that the signers can enrol.  QA
then completes the signer registry, and the director and QA approve the
first version of the repository's `.qms/` files on paper, in the genesis
record.  Only then is the repository added.

## What you are installing

qms-signer is the signing service for a quality system kept in Forgejo.
When a document needs signatures, each signer opens the signing page from
the pull request, logs in again with the institution login, and
qms-signer records the signature as a signed, timestamped git tag in the
repository.

It runs as two services on a server of its own:

- **`qms-signer-web`,** the web app that people use and that Forgejo's
  webhook calls.  It listens on `127.0.0.1:8000`, behind nginx.
- **`qms-signer-worker`,** which checks pull requests and the controlled
  branch, writes the signers' names into the Approvals tables, and does
  the housekeeping: audit-log anchors, the Forgejo settings check and
  backups.  There is exactly one worker per installation.

A third piece, **the confirmer**, does not run on this server and is not
yours to run.  When someone signs with the institution login, the login
system sends back a signed reply, and qms-signer puts that reply into the
repository as the proof of the login.  The proof is only as good as the
key it is checked with, and you, holding qms-signer's signing key, could
otherwise write a reply of your own and sign it with a key of your own.
So the keys are recorded by someone else: the confirmer fetches the login
system's published keys itself and records, in the repository, each one
that verifies a reply.  It runs as a Forgejo Actions workflow on a machine
of the Forgejo administrator's, with a key you never hold.  A signature
counts only once the key behind it is recorded, which takes a few minutes
the first time and whenever the login system changes its keys.  With the
confirmer, signing as someone else takes two administrators acting
together, which is what Part 11 asks for (21 CFR 11.200(a)(3)).

It connects to:

| What | Why |
|---|---|
| Forgejo | Reads repositories and pull requests, and pushes tags and commits, as the account `qms-bot`.  People log in to qms-signer with their Forgejo account.  Forgejo calls qms-signer's webhook. |
| The institution login (OIDC or SAML) | The second login at the moment of signing. |
| A timestamping authority (TSA) | An independent time on every signature, over HTTPS. |
| A mail relay | Receipts, alerts and reports, by SMTP. |
| The confirmer's repository in Forgejo | qms-signer starts the confirmer's workflow there, and can do nothing else in it. |

Where everything lives:

| Path | What | Owner and mode |
|---|---|---|
| `/opt/qms-signer/src` | The source code, at the validated release | root |
| `/opt/qms-signer/venv` | The installed program and its Python packages | root |
| `/etc/qms-signer/config.toml` | The configuration | root, group qms-signer, `0640` |
| `/etc/qms-signer/` (other files) | The signing key and the secret files | qms-signer, `0600` |
| `/var/lib/qms-signer` | The database with the audit log, the login evidence, and qms-signer's own copies of the repositories | qms-signer, `0700` |
| `/var/lib/qms-signer/backups` | The backups, to be copied off the server | qms-signer, `0700` |

The configuration belongs to root so that qms-signer cannot change its
own settings, in particular the genesis pins of Part 2.

## Before you start

Ask for these early; the institution-login registration is often the
slowest.

| What | Usually from | Step |
|---|---|---|
| A server or virtual machine of its own, running Debian 13 (Ubuntu 24.04 also works, with the changes noted in Steps 1 and 10).  2 CPUs, 2 GB of memory and 20 GB of disk is plenty to start. | IT | 1 |
| A DNS name for it, such as `signer.example.edu`, and a TLS certificate for that name | IT | 10 |
| Network access: HTTPS (port 443, and 80 for the redirect) in from users and from Forgejo; out to Forgejo, the institution login, the TSA and the mail relay | IT | |
| Forgejo 17 or later, with the organization that holds the QMS repository, and its administrator's help | Forgejo administrator | 4, 5, Part 2 |
| Forgejo Actions switched on in Forgejo (`[actions] ENABLED`, its default), and a small machine for the confirmer's runner that the Forgejo administrator looks after and you do not: not this server.  It needs to reach Forgejo, the institution login and the TSA | Forgejo administrator | The confirmer |
| qms-signer registered with the institution login | Central IT | 6 |
| The TSA's URL | QA, who also puts the TSA's certificates in the repository (`.qms/tsa-roots.pem`) | 8 |
| A mail relay that accepts mail from this server, and the email addresses of QA and of IT security | IT, QA | 8 |

**Why a server of its own:** the people who run Forgejo, this server and
the institution login should, where possible, be different people, so
that no one person can both change the records and the checks on them.

**About mail:** qms-signer hands mail to the relay with plain SMTP (port 25
by default), without logging in and without STARTTLS.  The relay must
accept mail from this server's address, as most institutional relays do
for internal servers.

## Part 1: Install qms-signer

### Step 1: Prepare the server

Install the programs qms-signer uses, and nginx:

```
sudo apt update
sudo apt install python3 python3-venv git openssh-client openssl \
    xmlsec1 nginx
```

`xmlsec1` is needed only for SAML.  qms-signer needs Python 3.12 or
later: `python3 --version` shows 3.13 on Debian 13 and 3.12 on Ubuntu
24.04.  Debian 12's 3.11 is too old.

The server's clock must be right: qms-signer refuses to sign when its
clock and the TSA's differ by more than 2 minutes.  `timedatectl` should
show `System clock synchronized: yes`; if it does not, install
`systemd-timesyncd` or `chrony`.

Create the account qms-signer runs as, and its folders:

```
sudo useradd --system --home-dir /var/lib/qms-signer \
    --shell /usr/sbin/nologin qms-signer
sudo install -d -o qms-signer -g qms-signer -m 0700 /var/lib/qms-signer
sudo install -d -o root -g qms-signer -m 0750 /etc/qms-signer
```

### Step 2: Get qms-signer and install it

qms-signer is installed from its source code, at the release QA
validated.  The source goes in `/opt/qms-signer/src`, and the program,
with the Python packages it needs, in a virtual environment at
`/opt/qms-signer/venv`, so nothing else on the server changes.

1. Download the release QA named (here `v0.1.0`), and note its commit for
   the installation record:
   ```
   sudo git clone --branch v0.1.0 \
       https://github.com/pwighton/qms-signer.git /opt/qms-signer/src
   sudo git -C /opt/qms-signer/src rev-parse HEAD
   ```
2. Make the virtual environment and give it pip 26 or later, which the
   next step needs.  The pip that comes with the system is older.
   ```
   sudo python3 -m venv /opt/qms-signer/venv
   sudo /opt/qms-signer/venv/bin/pip install pip==26.2.1
   ```
3. Install qms-signer.  The date makes pip choose only package versions
   published before it, so the server gets the versions that were tested,
   not whatever is newest today.  Each release's copy of this guide gives
   its own date.
   ```
   sudo /opt/qms-signer/venv/bin/pip install \
       --uploaded-prior-to 2026-10-15T00:00:00Z \
       '/opt/qms-signer/src[service,saml]'
   ```
   Leave out `,saml` if the institution login uses OIDC only.
4. Check: `/opt/qms-signer/venv/bin/qms-signer --help` lists the
   commands.

From here on, the guide runs qms-signer's commands as its own account.
This alias saves typing; add it to your `~/.bashrc` to keep it:

```
alias qms-signer='sudo -H -u qms-signer /opt/qms-signer/venv/bin/qms-signer'
```

The commands read `/etc/qms-signer/config.toml` unless given `--config`.

### Step 3: Make the service's signing key

qms-signer signs every signature with a key of its own.  The key is made
on this server and stays here, apart from one copy kept under key custody
(WI-003).  Its public half goes into the repository, in
`.qms/allowed_signers`, so that anyone can check the signatures.

```
sudo ssh-keygen -t ed25519 -N '' -C qms-signing-service \
    -f /etc/qms-signer/service-key
sudo chown qms-signer:qms-signer /etc/qms-signer/service-key \
    /etc/qms-signer/service-key.pub
sudo ssh-keygen -l -f /etc/qms-signer/service-key.pub
```

The key has no passphrase because the service uses it unattended; the
file permissions protect it.  Record the fingerprint the last command
prints (`SHA256:...`) in the installation record (IQ-06).

**Make the custody copy now,** as WI-003 describes.  The backups in Part 3
leave the key out on purpose.

**Give QA the line for `.qms/allowed_signers`.**  This prints it:

```
key=$(sudo cut -d' ' -f1,2 /etc/qms-signer/service-key.pub)
printf 'qms-signing-service namespaces="git",valid-after="%s000000Z" %s\n' \
    "$(date -u +%Y%m%d)" "$key"
```

It looks like this, with today's date: the key is not trusted for
anything signed before it was made.

```
qms-signing-service namespaces="git",valid-after="20261104000000Z" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...
```

### Step 4: Create qms-signer's accounts in Forgejo (Forgejo administrator)

qms-signer uses two ordinary Forgejo accounts.  Neither is an
administrator.

- **`qms-bot`** is the account qms-signer acts as in Forgejo.  It posts
  the comments and status on pull requests, pushes the signature tags,
  and commits the names into the Approvals tables.
- **`qms-auditor`** is used only by the weekly check of Forgejo's
  settings, with a read-only token.  It is optional.  Without it, the
  check is run by hand (Part 3).

In Forgejo, under *Site administration*, *User accounts*, *Create user
account*, create each one.  Keep their passwords as the institution keeps
service-account passwords.  Then log in as each account and create its
token under *Settings*, *Applications*, *Generate new token*:

| Account | Token name | Repository and organization access | Permissions |
|---|---|---|---|
| `qms-bot` | `qms-signer` | All (public, private, and limited) | issue: Read and write; repository: Read and write; the rest: No access |
| `qms-auditor` | `forgejo-audit` | All (public, private, and limited) | organization: Read; repository: Read; user: Read; the rest: No access |

Copy each token when it appears: Forgejo shows it only once.  It goes into
a file in Step 7.  Both accounts get access to repositories in Part 2.

### Step 5: Register qms-signer with Forgejo (Forgejo administrator)

People log in to qms-signer with their Forgejo account, so Forgejo needs
to know qms-signer as an application.  Log in to Forgejo as `qms-bot`,
open *Settings*, *Applications*, and under *Create a new OAuth2
application* enter:

- **Application name:** `qms-signer`;
- **Redirect URIs:** `https://signer.example.edu/auth/forgejo/callback`,
  with qms-signer's own name;
- **Confidential client:** ticked.

Forgejo then shows a client ID, for the configuration (Step 8), and a
client secret, for a file (Step 7).  The secret is shown only once.

Forgejo's own setting `[oauth2] ENABLED` must be `true`, which is its
default.

### Step 6: Register qms-signer with the institution login (central IT)

Give central IT `docs/login-system-requirements.md` from the source code.
It says what the login system must do for signing, such as always asking
for the password at a forced login, and how each point is checked.

- **For OIDC,** central IT registers a confidential client with the
  redirect URI `https://signer.example.edu/auth/oidc/callback` and the
  scope `openid`.  They give you the issuer URL, the client ID and the
  client secret.
- **For SAML,** they need qms-signer's metadata, which it publishes at
  `https://signer.example.edu/auth/saml/metadata` once it is running
  (Step 11).  Ask them now for the login system's entity ID and its
  metadata URL, and whether people are identified by a persistent NameID
  or by an attribute (Step 8).

### Step 7: Write the secret files

Each secret is in a file of its own, readable only by qms-signer, so the
configuration file can be shown and reviewed without revealing them.

Two are random values that you make here:

```
for name in secret-key webhook-secret; do
    openssl rand -hex 32 | sudo install -m 0600 -o qms-signer \
        -g qms-signer /dev/stdin /etc/qms-signer/$name
done
```

The others are values from Steps 4 to 6.  This small function reads a
value without showing it on screen and writes it to the right file:

```
put_secret() {
    read -rsp "$1: " value && echo &&
    printf '%s\n' "$value" | sudo install -m 0600 -o qms-signer \
        -g qms-signer /dev/stdin "/etc/qms-signer/$1"
    unset value
}
put_secret forgejo-bot-token        # qms-bot's token, Step 4
put_secret forgejo-oauth2-secret    # the OAuth2 client secret, Step 5
put_secret oidc-client-secret       # from central IT, OIDC only
put_secret forgejo-audit-token      # qms-auditor's token, if used
```

| File | What it is |
|---|---|
| `secret-key` | Protects the login sessions of the web app. |
| `webhook-secret` | Shared with Forgejo's webhook, which proves each call came from Forgejo.  You paste it into Forgejo in Part 2. |
| `forgejo-bot-token` | `qms-bot`'s token. |
| `forgejo-oauth2-secret` | The client secret of qms-signer's OAuth2 application in Forgejo. |
| `oidc-client-secret` | The client secret from central IT (OIDC only). |
| `forgejo-audit-token` | `qms-auditor`'s read-only token (optional). |

### Step 8: Write the configuration

Start from the example:

```
sudo install -m 0640 -o root -g qms-signer \
    /opt/qms-signer/src/deploy/config.example.toml \
    /etc/qms-signer/config.toml
sudoedit /etc/qms-signer/config.toml
```

Replace every `example.edu` value.  Section by section:

- **`[service]`:** `base_url` is qms-signer's address as people see it,
  `https://signer.example.edu`.
- **`[forgejo]`:** `url` is Forgejo's address as people see it.
  `internal_url` is how this server reaches Forgejo, usually the same.
  `oauth2_client_id` is the client ID from Step 5.
- **The `[[repo]]` block:** leave it commented out for now.  Without it,
  qms-signer only enrols signers.  Part 2 adds it.
- **`[signing]`:** `tagger` names qms-signer, with an email address of
  the institution, in the tags it makes.
- **`[tsa]`:** the TSA's URL from QA.  Several can be listed, to be tried
  in turn.
- **`[auth]`:** `enabled` lists the login methods offered at signing:
  `oidc`, `saml`, or both.  Leave the other settings at their defaults
  unless QA decides otherwise.
- **`[auth.oidc]` or `[auth.saml]`:** the values from central IT (Step 6).
  For SAML, `subject_attribute` names the attribute that identifies
  people; leave it out to use the persistent NameID.
- **`[notify]`:** the mail relay, the sender address, and the addresses
  of QA and of IT security.
- **`[audit]`, `[forgejo_audit]`, `[backup]`:** the schedules of the
  housekeeping (Part 3).  WI-003 says how to choose them; the defaults
  are a daily anchor and backup, and a weekly settings check.  Without
  `qms-auditor`, comment out `[forgejo_audit] token_file`.

Then check it:

```
qms-signer check-config
```

It reads every setting and secret file, contacts Forgejo and the
institution login, and ends with `ok` or with the problems it found.  At
this point it also says `repositories: none yet, so nothing can be signed
(enrolment only)`.

### Step 9: Start the services

```
sudo cp /opt/qms-signer/src/deploy/qms-signer-web.service \
    /opt/qms-signer/src/deploy/qms-signer-worker.service \
    /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now qms-signer-web qms-signer-worker
systemctl status qms-signer-web qms-signer-worker
curl -s http://127.0.0.1:8000/healthz
```

Both services should be `active (running)`, and `/healthz` should answer
with `"ok":true`.  If not, `journalctl -u qms-signer-web -u
qms-signer-worker` shows why.

The units only let qms-signer write to `/var/lib/qms-signer`.  If
`[backup] folder` is elsewhere, add it to `ReadWritePaths` in
`qms-signer-worker.service`.

### Step 10: Put nginx in front

nginx takes the HTTPS connections and passes them to the web app.

```
sudo cp /opt/qms-signer/src/deploy/nginx-site.conf \
    /etc/nginx/sites-available/qms-signer
sudoedit /etc/nginx/sites-available/qms-signer
```

Replace `signer.example.edu` with the server's name, and the
`ssl_certificate` and `ssl_certificate_key` paths with your certificate's.
On Ubuntu 24.04, whose nginx is older, remove the line `http2 on;` and
add `http2` to the two `listen` lines for port 443 instead
(`listen 443 ssl http2;` and `listen [::]:443 ssl http2;`).  Then enable
the site:

```
sudo ln -s /etc/nginx/sites-available/qms-signer /etc/nginx/sites-enabled/
sudo nginx -t
sudo systemctl reload nginx
```

### Step 11: Check it works

1. Open `https://signer.example.edu/healthz` in a browser.  It should
   answer with `"ok":true`, over HTTPS with no certificate warning.
2. Open `https://signer.example.edu`.  It says qms-signer does not look
   after any repository yet, and links to the enrolment page.
3. Follow the link, log in with your Forgejo account, and log in again
   with the institution login.  The page shows your Forgejo account
   number and your institution-login identity.
4. For SAML, now give central IT the metadata URL (Step 6).

qms-signer is now ready for enrolment.  Tell QA: each signer goes to
`https://signer.example.edu/enroll` and sends QA what it shows, for the
signer registry (WI-002).

## The confirmer (Forgejo administrator)

This section is for the Forgejo administrator, on a machine of theirs.
The administrator of the qms-signer server should not have an account on
that machine, and takes no part except where a step says so.

What gets set up: an account (`qms-confirmer`), a private repository
(`institute/qms-confirm`) holding a workflow, a runner that serves only
that repository, and the confirmer's key.

### Step C1: Install the confirmer's program and make its key

On the runner's machine, install the same release of qms-signer as on the
server, as Part 1's Steps 1 and 2 do, without the `service` extra: the
packages `git`, `openssh-client`, `openssl` and, for SAML, `xmlsec1`; the
source at the validated tag; and

```
sudo /opt/qms-signer/venv/bin/pip install --uploaded-prior-to <date> \
    '/opt/qms-signer/src[saml]'
```

with the date Step 2 gives.  This provides the command
`/opt/qms-signer/venv/bin/qms-confirm`.  Then make the key:

```
ssh-keygen -t ed25519 -N '' -C qms-login-confirmer -f confirmer-key
ssh-keygen -l -f confirmer-key.pub
```

Record the fingerprint (IQ-13), and keep a copy of `confirmer-key` under
key custody, apart from the custody copy of qms-signer's own key (WI-003).
**Give QA the line for `.qms/allowed_signers`,** which this prints:

```
printf 'qms-login-confirmer namespaces="qms-login-key",valid-after="%s000000Z" %s\n' \
    "$(date -u +%Y%m%d)" "$(cut -d' ' -f1,2 confirmer-key.pub)"
```

QA puts it into the file next to the service's line from Step 3, before
the genesis record is signed.  The `namespaces` part is what keeps the two
keys apart: the confirmer's key cannot make a signature, and qms-signer's
key cannot make a confirmation.

### Step C2: Create the confirmer's account and repository

1. Create the account `qms-confirmer`, an ordinary account like
   `qms-bot`.  Logged in as it, generate a token named `qms-confirm` with
   *repository: Read and write* and nothing else.
2. In the organization, create a **private** repository, for example
   `qms-confirm`, initialised with a README.  In its *Settings*, switch
   *Actions* on.
3. Add the workflow.  Copy `deploy/confirm/confirm.yml` from the source
   to `.forgejo/workflows/confirm.yml` in the repository, and set the four
   values under `env`:
   - `FORGE_URL`: Forgejo's address as the runner reaches it;
   - `QMS_CONFIRM_USER`: `qms-confirmer`;
   - `TSA_URL`: the TSA's URL, the one qms-signer uses;
   - `QMS_CONFIRM`: `/opt/qms-signer/venv/bin/qms-confirm`.
4. In the repository's *Settings*, *Actions*, *Secrets*, add
   `CONFIRMER_SSH_KEY` (the whole contents of `confirmer-key`) and
   `CONFIRMER_TOKEN` (the token from item 1).  Then delete `confirmer-key`
   from the machine: the workflow gets it from the secret, and the
   custody copy is the spare.

### Step C3: Let qms-bot start the workflow, and nothing else

qms-signer asks for a key to be confirmed by starting the workflow.  In
the organization's *Teams*, create a team, for example `dispatchers`:
*Specific repositories*; under the per-section permissions, **Actions:
Write** and every other section *No access*.  Add the confirmer's
repository and make `qms-bot` its only member.  Do not add `qms-bot` as a
collaborator of that repository, and keep it out of every other team that
includes it.

With this, `qms-bot` can start the workflow but cannot read the
repository's files, push to it, see its secrets or change its settings.
Step 15's check confirms it.

### Step C4: Register the runner

Install Forgejo's runner, version 13.3.0 or later, on the machine
(`https://forgejo.org/docs/latest/admin/actions/runner-installation/`).
In the confirmer's repository, under *Settings*, *Actions*, *Runners*,
create a registration token.  It must be a runner of **this repository**,
not of the organization or the site, so that no other repository's
workflow can run on it.  Then, as a dedicated unprivileged account on the
machine:

```
forgejo-runner generate-config > config.yml
forgejo-runner -c config.yml register --no-interactive \
    --instance https://forge.example.edu --token <registration token> \
    --name qms-confirm --labels qms-confirm:host
forgejo-runner -c config.yml daemon
```

The label `qms-confirm:host` makes jobs run directly on the machine,
without containers, which is all this workflow needs.  Run the last
command as a service so that it starts with the machine.

### Step C5: For each QMS repository

Part 2 says when.  For each repository qms-signer looks after:

1. Add `qms-confirmer` to the repository as a collaborator with *Write*
   access, so it can push its tags.
2. Under *Tags*, *Tag protection*, add a rule for `loginkey/*` with
   `qms-confirmer` as the only allowed user.
3. Switch *Actions* off in the repository's settings.  A workflow there
   could be started by a tag `qms-bot` pushes.
4. In the confirmer's repository, add the file
   `pins/<owner>/<name>.toml` holding the repository's genesis pins,
   **copied by you from the signed genesis record,** not taken from the
   qms-signer administrator.  It has the form that `qms-verify trust
   --init` prints (Step 14).  The confirmer works for no repository
   without its pins.

### What the confirmer needs afterwards

Nothing, day to day.  The workflow's runs are listed under *Actions* in
its repository: one run for each new key, a few a year.  A run that ends
with `NOT CONFIRMED` means a login reply did not verify with any key the
login system publishes; QA is emailed by qms-signer and will ask you to
look.  Upgrade `qms-confirm` together with qms-signer, to the same
release.

## Part 2: Add a repository

Do this for each repository qms-signer is to look after, once the
repository's genesis record is signed.
The genesis record is the paper on which the director and QA approve the
first version of the repository's `.qms/` files, by their fingerprints.
Those fingerprints are the **genesis pins**.  qms-signer trusts a later
change to those files only if it was signed under the version before, so
the pins are where its trust starts.  They are kept in qms-signer's
configuration on this server, not in the repository, so that whoever can
change the repository cannot also change the pins.

In the steps below, the repository is `institute/qms`.

### Step 12: Give qms-signer's accounts access (Forgejo administrator)

In the organization's *Teams*:

- **A team for `qms-bot`,** for example `qms-signer`: Write access,
  *Specific repositories*, with `qms-bot` as its only member.  Add the
  repository to it.
- **A team for `qms-auditor`,** for example `auditors`: *Administrator
  access*, *Specific repositories*, with `qms-auditor` as its only member.
  Add the repository to it, and the confirmer's repository too, so the
  settings check can look at both.  Administrator access lets it read the
  repositories' protection settings; its token can only read.

Neither team is set to include all repositories: that would give `qms-bot`
the confirmer's repository.

### Step 13: Protect the repository (Forgejo administrator)

In the repository's *Settings*:

1. **Pull requests** (under *Advanced settings*):
   - merge styles: *Create merge commit*, *Rebase then create merge
     commit* and *Create squash commit* on; *Rebase then fast-forward*
     and *Fast-forward only* off.  Those two would put every draft commit
     of a pull request on the controlled branch itself;
   - default merge style: *Create merge commit*;
   - *Delete pull request branch after merge by default*: on.
2. **Tags**, *Tag protection*: four rules, for the tag patterns `sig/*`,
   `ts/*`, `ev/*` and `audit/*`, each with `qms-bot` as the only allowed
   user.  Nobody else can then make, move or delete the signature tags.
3. **Branches**, *Add new rule*, for `main`:
   - *Disable push*;
   - *Enable status check*, with the pattern `qms/signatures`;
   - *Block merge if pull request is outdated*;
   - *Enforce this rule for repository admins*;
   - optionally, under *Enable merge*, QA's team as the only one in
     *Whitelisted teams for merging*.
4. **Webhooks**, *Add webhook*, *Forgejo*:
   - *Target URL*: `https://signer.example.edu/hooks/forgejo`;
   - *HTTP method* POST, *POST content type* `application/json`;
   - *Secret*: the contents of `/etc/qms-signer/webhook-secret` (`sudo cat`
     it on this server);
   - *Custom events*: *Push*, and under pull request events
     *Modification* and *Synchronized*;
   - *Active*.

Forgejo only calls webhooks on hosts its `[webhook] ALLOWED_HOST_LIST`
allows.  Its default allows only public addresses, so if qms-signer's
name resolves to a private address, the Forgejo administrator adds it
there.  If this Forgejo serves only the QMS, `[repository] DISABLE_FORKS
= true` also removes the *Fork* button, since pull requests from forks
cannot be signed.

Then do Step C5 of the confirmer's section for this repository: the
confirmer's access, the `loginkey/*` tag rule, Actions off, and the pins
file.

You don't have to get every box right by eye: Step 15 checks them all.

### Step 14: Add the repository to the configuration

The genesis record lists the pins: the commit that brought the `.qms/`
files to `main`, and a fingerprint for each of the four files.  You can
print them yourself from a clone of the repository (with your own Forgejo
account), giving the commit named in the genesis record:

```
git clone https://forge.example.edu/institute/qms.git ~/qms
/opt/qms-signer/venv/bin/qms-verify --repo ~/qms trust --init 1f0c...
```

It prints:

```
# Genesis pins: copy the values into the genesis record.
genesis_commit = "1f0c..."

[blobs]
".qms/policy.yaml" = "a3b9..."
".qms/signers.yaml" = "..."
".qms/allowed_signers" = "..."
".qms/tsa-roots.pem" = "..."
```

Uncomment the `[[repo]]` block in `/etc/qms-signer/config.toml`
(`sudoedit`), set `full_name`, and copy in `genesis_commit` and, under
`[repo.genesis_blobs]`, the four lines under `[blobs]`.  Check them
against the signed genesis record, character by character; the
installation record asks for this (IQ-07).  Then:

```
qms-signer check-config
sudo systemctl restart qms-signer-web qms-signer-worker
```

Also fill in the `[confirm]` section, once for the installation:
`repository` is the confirmer's repository (`institute/qms-confirm`) and
`account` its account (`qms-confirmer`).  Leave the timings as they are.

`check-config` now names the repository and confirms `qms-bot` can write
to it.  It also checks two things that the signatures depend on, and
reports a problem if either is missing from the repository's `.qms/`
files, which only QA can change, by a signed pull request:

- **`login_systems` in `.qms/policy.yaml`** must name the institution
  login exactly as `[auth.oidc]` or `[auth.saml]` does: for OIDC the
  `issuer` and `client_id`; for SAML the `entity_id`, `metadata_url` and
  `sp_entity_id`.  Give QA these values before the genesis record is
  written.  A login system the policy does not name is not offered for
  signing, because its signatures would not count.
- **`.qms/allowed_signers`** must hold the confirmer's line (Step C1).

For another repository later, add another `[[repo]]` block.

**Before the first real signature,** QA and central IT look at what the
login system actually sends.  Its reply is stored whole in the repository,
permanently, and cannot be trimmed afterwards.  The validation package's
PQ-03, step 6, is this check, and `docs/login-system-requirements.md`
(L17) says what to look for.  If the reply holds more about people than
the institute wants in its permanent record, central IT narrows what it
releases to qms-signer first.

### Step 15: Check Forgejo's settings and record the installation

```
qms-signer forgejo-audit
```

This compares the repository's settings with what qms-signer needs and
lists each item as OK or PROBLEM, then lists the few things only a person
can check, such as Forgejo's own configuration file.  Fix any problem and
run it again until it reports `0 problems`.

It uses `qms-auditor`'s token.  Without that account, a Forgejo
administrator makes a read-only token (the permissions of Step 4) on an
account with administrator access to the repository, and you run
`qms-signer forgejo-audit --token-file FILE`, with the token in a file
the qms-signer account can read.  Delete the token afterwards.

Then fill in the installation record, `docs/validation/iq.md` in the
source code, and keep the outputs with it.

## Part 3: Day to day

### Logs

```
journalctl -u qms-signer-web -u qms-signer-worker
```

The web app logs each request and each login; the worker logs each check
it makes.  The audit log, which is the record that counts, is in the
database; `qms-signer audit-verify` checks it.

### What qms-signer does on its own

The worker, without being asked:

- checks every open pull request every 2 minutes, and at once when
  Forgejo's webhook reports a change;
- checks every 15 minutes that the controlled branch holds only signed
  content and that every signature tag is still in Forgejo, puts back any
  that was deleted, and emails QA (and IT security, for tags) about any
  problem;
- asks the confirmer to confirm a login-system key it has not seen
  confirmed, when someone signs with one: at once, and again 2 and 10
  minutes later.  It emails QA when the key is confirmed, and, 10 minutes
  after the last request, if it was not;
- anchors the audit log (`[audit]`): at most once a day, after new
  activity, it makes a timestamped `audit/<date>` tag in each repository
  and emails QA.  These make a rewritten audit log detectable;
- checks Forgejo's settings (`[forgejo_audit]`), weekly, and emails QA
  the report;
- backs itself up (`[backup]`), daily.

A failed backup or settings check emails QA and is tried again after its
interval; an anchor that cannot be made is logged and tried again at the
next check.  The anchor and the settings check start once Part 2 has added
a repository; backups start at once.

### Commands

| Command | What it does |
|---|---|
| `qms-signer check-config` | Reads and checks the configuration. |
| `qms-signer audit-verify` | Checks the audit log's chain and compares it with the anchors. |
| `qms-signer forgejo-audit` | Checks Forgejo's settings now. |
| `qms-signer backup` | Makes a backup now. |
| `qms-signer unlock USER` | Ends a signing lockout early, when QA asks. |
| `qms-signer confirm-keys` | Asks the confirmer again about logins it could not confirm, once the Forgejo administrator has the confirmer running again. |
| `qms-signer verifier-packages FOLDER` | Downloads the package files that an archive's verifier needs to check SAML logins (below). |
| `qms-signer audit-report ... -o FOLDER` | The audit pack for an inspection (WI-004). |
| `qms-signer export FOLDER` | A self-checking archive of every repository, or of one with `--repo OWNER/NAME` (WI-004). |

`qms-signer COMMAND --help` explains each.  The commands run as the
qms-signer account, so `-o` and `export` need a folder it can write, such
as one under `/var/lib/qms-signer`.

**Archives and SAML.**  An archive carries its own copy of the verifier,
which runs with plain Python.  Checking a login made with SAML also needs
the pysaml2 library, so when the policy names a SAML login system the
archive includes pysaml2's package files, and `export` refuses to make
one without them.  Download them once after installing, and again after
each upgrade (this needs the internet; `export` itself does not):

```
sudo -u qms-signer qms-signer verifier-packages \
    /var/lib/qms-signer/verifier-packages
qms-signer export --packages /var/lib/qms-signer/verifier-packages FOLDER
```

Setting `QMS_VERIFIER_PACKAGES` in the environment does the same as
`--packages`.  The files are the versions this installation runs, for
Linux on x86-64 and ARM, about 12 MB.

### When a login cannot be confirmed

QA gets the email "a login could NOT be confirmed", and the signature
stays *waiting*.  Ask the Forgejo administrator to look at the workflow's
runs in the confirmer's repository.

- **No run, or a run that never started:** the runner was down.  Once it
  is up, run `qms-signer confirm-keys`.  The signature counts as soon as
  the key is confirmed.
- **A run that failed for another reason** (the login system or the TSA
  could not be reached, the pins file is missing): fix that, then
  `qms-signer confirm-keys`.
- **A run that says `NOT CONFIRMED`:** the reply did not verify with any
  key the login system publishes.  Either the login system withdrew the
  key within minutes of using it, or the reply did not come from the
  login system.  Treat it as a suspected misuse of a signature until
  central IT has explained it (WI-003).  A signature whose key can no
  longer be confirmed never counts; the document needs a new commit and
  is signed again.

### Backups

Each backup is a folder `qms-signer-<date>-<time>` in `[backup] folder`
(by default `/var/lib/qms-signer/backups`), holding:

- `qms-signer.db`: the database, with the audit log;
- `evidence/`: qms-signer's own copies of the institution login's signed
  replies (the ones that count are in the repository);
- `mirror/`: qms-signer's copy of each repository, as a git bundle;
- `config.toml`: the configuration;
- `MANIFEST.sha256`: a checksum of every file.

The newest 14 are kept.  **Have the institution's backup system copy that
folder off the server:** a backup on the same disk does not survive the
disk.  The signing key and the secret files are not in the backups; the
key is kept under key custody and the secrets can be made again.

### Restoring from a backup

**If the server itself was lost,** build a new one first: Part 1 Steps 1,
2, 9 and 10.  Put back the signing key from key custody and `config.toml`
from the backup, and write the secret files again (Step 7).  A token or
secret lost with the server is made again and entered where it is used:
a new token for each Forgejo account, a new OAuth2 client secret
(*Regenerate secret* in Forgejo), a new OIDC client secret from central
IT, and a new webhook secret in each repository's webhook.

Then, in a root shell (`sudo -i`), since the backup folders are readable
only by qms-signer:

1. Stop qms-signer:
   ```
   systemctl stop qms-signer-web qms-signer-worker
   ```
2. Choose the backup and check it is complete:
   ```
   B=/var/lib/qms-signer/backups/qms-signer-20261104-020000
   (cd $B && sha256sum --check --quiet MANIFEST.sha256)
   ```
   No output means every file is as it was written.
3. Move the present state aside rather than deleting it (on a new server
   some of these do not exist yet):
   ```
   cd /var/lib/qms-signer
   mkdir before-restore
   mv qms-signer.db* evidence mirror before-restore/
   ```
4. Copy the backup in.  Each bundle in `mirror/` is named
   `<owner>__<name>.bundle` and becomes `mirror/<owner>/<name>.git`:
   ```
   cp $B/qms-signer.db /var/lib/qms-signer/
   cp -r $B/evidence /var/lib/qms-signer/
   for bundle in $B/mirror/*.bundle; do
       name=$(basename $bundle .bundle)
       git clone --quiet --mirror $bundle \
           /var/lib/qms-signer/mirror/${name%%__*}/${name#*__}.git
   done
   chown -R qms-signer:qms-signer /var/lib/qms-signer
   ```
5. Start qms-signer, leave the root shell, and check the audit log:
   ```
   systemctl start qms-signer-web qms-signer-worker
   exit
   qms-signer audit-verify
   ```

If an anchor was made after the backup, `audit-verify` reports that the
entry it covers is missing from the log.  That is the record of what the
restore lost.  Report it to QA; the disaster-recovery work instruction
says what follows.

### Upgrading

Install a new release only once QA has approved it, as WI-003 describes,
and repeat the validation it asks for after a change.

```
sudo git -C /opt/qms-signer/src fetch --tags
sudo git -C /opt/qms-signer/src checkout v0.2.0
sudo git -C /opt/qms-signer/src rev-parse HEAD
```

Then run Step 2's `pip install` again, with the date given in the new
release's copy of this guide (`/opt/qms-signer/src/deploy/README.md`).
Compare the new release's `deploy/` files with the installed copies, for
example `diff /opt/qms-signer/src/deploy/qms-signer-web.service
/etc/systemd/system/qms-signer-web.service`, and bring over any change.
Finally:

```
qms-signer check-config
sudo systemctl restart qms-signer-web qms-signer-worker
```
