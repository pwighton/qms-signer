# A walkthrough of the qms-signer demo

This walkthrough demostrates how a small institute signs
and releases its quality documents with qms-signer, what happens when
someone tries to get around the signatures, and what an auditor can check
afterwards.

## Overview

A fictitious institute keeps its Quality Manual (QM-001) and sixteen procedures
(SOP-001 to SOP-016) as text files in a Git repository,
`demo-institute/obs-qms`.  Six programs run on your machine.

Three are the system itself, which an institute would install:

| Program | What it is | Address |
|---|---|---|
| [Forgejo](https://forgejo.org/) | The forge: it hosts the repository and its pull requests | http://forgejo.localhost:3000 |
| qms-signer | The signing service (this repository) | http://signer.localhost:8000 |
| [Forgejo runner](https://forgejo.org/docs/latest/admin/actions/#forgejo-runner) | Runs the confirmer, which records the login system's signing keys (Scenario 1, step 4) | none: it works in the background |

Three are stand-ins for services a real institute already has, or uses
from outside:

| Program | What it stands in for | Address |
|---|---|---|
| Keycloak | The institution's login system | http://keycloak.localhost:8080 |
| Mailpit | The institution's email: it catches every email the others send, for everyone | http://mail.localhost:8025 |
| sigstore timestamp-server | An outside timestamping authority (TSA), which states when each signature was made | none: it works in the background |

The TSA must be an outside service in a real installation, so that nobody
at the institute can backdate a signature.  The demo runs its own only so
that it works without the internet.

### Overview

A *pull request* is a proposed change to the repository, which people review
before it is *merged* into `main`, the branch that holds the released documents.
A *signature* is a small signed record that qms-signer stores in the repository
as a *git tag*.  It names one document, its exact content, one person and one
role, and it carries the time from an independent timestamping authority (TSA).

**The people.**  Each password is the login followed by `-demo`.

| Person | Login | Password | Role |
|---|---|---|---|
| Alice Smith | alice | alice-demo | Author |
| Bob Jones | bob | bob-demo | Approver (the director) |
| Carol Diaz | carol | carol-demo | QA Representative; only she may merge |
| Dave Lee | dave | dave-demo | Approver of SOPs, when Bob is away |
| Mallory Grey | mallory | mallory-demo | Can edit; has no signing rights |

You will switch between people often.  Forgejo and Keycloak each remember
who is logged in, so signing out of Forgejo alone is not enough: "Sign in
with keycloak" would log the same person straight back in.  To change
person, do one of these:

- sign out of Forgejo, then sign out of Keycloak: open
  http://keycloak.localhost:8080/realms/demo/protocol/openid-connect/logout
  and click "Logout";
- close every private (incognito) window and open a new one.  Private
  windows and tabs that are open at the same time share one login;
- use a separate browser, or a separate browser profile, for each person.

## Before you start

From the `demo` folder:

```
docker compose up -d
docker compose logs -f setup      # wait for "setup: done", then Ctrl-C
```

To reset the demo, run `scripts/reset.sh`.  The scenarios build on each other,
so do them in order on a fresh demo.

**Without Docker.**  The demo can also run directly on your machine, which
`README.md` calls native mode and explains under "Without Docker (native
mode)".  Three things then differ from this walkthrough:

- Every address uses `localhost` in place of the program's own name, with
  the same port: Forgejo is at http://localhost:3000, not
  http://forgejo.localhost:3000.
- The scripts in `scripts/` need to be told, by putting `QMS_DEMO=native`
  in front: `QMS_DEMO=native scripts/reset.sh`.
- In Scenario 4, `qs` is
  `.venv/bin/qms-signer --config demo/native/state/signer/config.toml`,
  run from the qms-signer folder, and the `docker compose cp` lines are
  not needed: the files are already on your machine.

## Scenario 1: the first release

The institute releases all seventeen documents at once.  Each needs three
signatures: its Author, its Approver and the QA Representative.  That is
51 signatures.

1. **Look at `main`.**  [Log in as Alice and open the repository in
   Forgejo](http://forgejo.localhost:3000/demo-institute/obs-qms): click
   "Sign in" and then "Sign in with keycloak", with the login `alice` and
   the password `alice-demo`.  `main` holds only
   a README and the folder `.qms/`.  In `.qms/`, `policy.yaml` says which
   files are controlled documents and which roles sign them, and
   `signers.yaml` is the signer registry: who may sign in which role, and
   which institution login belongs to each person.
2. **[Open pull request
   #1](http://forgejo.localhost:3000/demo-institute/obs-qms/pulls/1)**,
   "First release of the QMS".  Its status
   `qms/signatures` is pending, "0 of 51 signatures".  The comment from
   `qms-bot` lists every document with a Sign link for each row.
3. **Alice signs.**  Still as Alice, click any Sign link.  The first time,
   Forgejo asks you to authorize qms-signer.
   - The signing page lists the documents.  Alice can sign the Author row
     of each.  Open one with "Read SOP-002" to see the text exactly as it
     will be signed.
   - Tick the Author row of every document.  There is no "tick all": a
     signature should follow a look at the document.
   - Click "Sign the ticked rows".  The next page states what she is
     about to sign.  Click either "Login (OIDC)" or "Login (SAML)".
     These are the two common ways an institution's login system talks
     to other programs.  A real installation would usually offer only the
     one its login system uses; the demo offers both to show that
     qms-signer works with either.
   - Keycloak asks for her password again, although she is logged in.
     That second login is the signature's proof of who signed.
   - The page "Signed" is her receipt.
4. **The first signature waits a moment.**  The receipt says the login
   system's signing key has not been confirmed yet, and the bot's comment
   shows "Alice Smith, waiting".  Within about half a minute the comment
   reads "17 of 51".  Here is why.
   - Keycloak signs its reply to every login.  qms-signer keeps that reply
     in the repository as the evidence of the login.
   - The evidence is worth something only if the key that signed it is
     really Keycloak's.  qms-signer may not vouch for that itself, because
     whoever runs it could then invent logins.
   - A separate program, the *confirmer*, run by the forge's
     administrator, fetches the key from Keycloak and records it.  Until
     it has, the signature does not count.
   - This happens once for each key, so later signatures count at once.
5. [**Look at Mailpit.**](http://mail.localhost:8025/)  Alice has a receipt naming all 17 signatures,
   with a copy to Carol as QA.  Carol also has "the login system's signing
   key was confirmed".
6. **Bob signs** the 17 Approver rows the same way.  [Go to the pull
   request, signed in as
   Bob](http://forgejo.localhost:3000/demo-institute/obs-qms/pulls/1), and
   click a Sign link in the Approver column.  Click the login button
   Alice did not use, to see the other way work.  His first
   signature waits too, because Keycloak signs OIDC logins and SAML logins
   with different keys, and each is confirmed once.
7. **Carol signs** the 17 QA Representative rows the same way.  [Go to
   the pull request, signed in as
   Carol](http://forgejo.localhost:3000/demo-institute/obs-qms/pulls/1),
   and click a Sign link in the QA Representative column.  She can use
   either login button.  Her signatures count at once, because both of
   Keycloak's keys are confirmed by now.  Now every row is
   signed.  `qms-bot` adds one commit that fills in every Approvals table,
   and the status turns to success, "All 51 signatures; tables filled in".
8. **Carol merges** the pull request in Forgejo.  Try it as Bob first:
   Forgejo does not let him.
9. **Look at the result.**  On `main`, open SOP-002: its Approvals table
   names Alice, Bob and Carol with the time of each signature.  The
   signatures themselves are tags.  To list the ones on SOP-002:

   ```
   git ls-remote --tags http://forgejo.localhost:3000/demo-institute/obs-qms.git 'refs/tags/sig/SOP-002/*'
   ```

   The names say what each one is: `sig/SOP-002/<content>/approver/p-bob`
   is Bob's signature as Approver on that exact content of SOP-002.  Each
   appears twice; the line ending in `^{}` is how Git lists a tag of this
   kind.  Without the last argument the command lists every tag, of five
   kinds:

   | Tag | What it is |
   |---|---|
   | `sig/` | A signature |
   | `ts/` | The TSA's timestamp for one signature |
   | `ev/` | Login evidence: Keycloak's signed reply to one login |
   | `loginkey/` | The confirmer's record of one of Keycloak's signing keys |
   | `audit/` | The daily anchor of qms-signer's audit log |

## Scenario 2: a revision, with a substitute approver

Alice revises SOP-002.  Bob is away, so Dave approves.

1. **Alice edits SOP-002** in Forgejo: open the file on `main` and click
   the pencil.  She
   - changes a sentence in Section 1.0;
   - sets `- Revision:` to 2 and gives a new effective date;
   - adds a row to the Record of Revisions, for example
     `| 2 | 2026-12-01 | Alice Smith | Clarified the purpose | No |`;
   - chooses "Create a new branch for this commit and start a pull
     request", and opens the pull request.
2. **The bot's comment** reads "0 of 3".  It also notes that the Approvals
   table still shows the earlier signatures.  Those belong to revision 1
   and say nothing about this one; qms-signer replaces them once all three
   rows are signed.
3. **Alice signs** as Author, **Dave** as Approver, and **Carol** as QA
   Representative.  The bot fills the table, and Carol merges.
4. **Look at SOP-002 on `main`.**  The table now names Dave as Approver.

## Scenario 3: getting around the signatures

Each case is something a person might try, and what stops or reports it.

For the cases that need an open pull request, let Alice revise another
document first, as in Scenario 2 (SOP-005, say), and sign it as Author.

### The wrong person at the login

1. **Inside Bob's session.**  As Bob, tick the Approver row and go as far
   as Keycloak's password page.  Type Carol's password.  Keycloak refuses:
   it asks for Bob's password and nobody else's.  qms-signer never hears
   of the attempt.  Keycloak counts it against Bob and emails him.
2. **After Bob's Keycloak session has ended.**  This happens when Bob
   stays logged in to Forgejo for longer than to Keycloak.  As Bob, open
   http://keycloak.localhost:8080/realms/demo/protocol/openid-connect/logout
   and click "Logout" (do not sign out of Forgejo).  Go back to the
   signing page and start signing again.
   Keycloak now shows a full login page.  Log in as carol.  Keycloak
   accepts her, but qms-signer sees that the login is not Bob's.  It signs
   nothing, says so, and emails QA and IT security "wrong person at a
   signing login for Bob Jones".

### Guessing a password

Type a wrong password for Bob five times at Keycloak.  Keycloak locks his
account for a minute and emails him after each wrong one.  The lockout is
the login system's job, because the password is typed there and qms-signer
never sees it.  A real login system must also tell IT security
(`docs/login-system-requirements.md`).

### Changing a document after it was signed

After Bob has signed the revision of SOP-005 as Approver, let Alice edit
the file again on the pull request's branch.  Within about 15 seconds the
bot's comment says "SOP-005 changed, so its 2 earlier signatures no longer
count", and the count is back to "0 of 3".  A signature is for one exact
content, so everyone signs the new one.

### Typing names into the table

As Mallory, edit SOP-006, write names and dates into its Approvals table
by hand, and open a pull request.  The bot's comment shows "0 of 3" and
says that what the table shows is not part of what is signed.  The status
stays pending, so Carol cannot merge it.  The table is a display; the
signatures are the tags.

### No signing rights

As Mallory, open any Sign link.  The signing page tells her there is
nothing for her to sign: the signer registry lists her, but with no role.

### An administrator forces a merge

Forgejo's site administrator can change any setting, including the ones
that protect `main`.  qms-signer cannot prevent that.  It can notice it.

```
scripts/tamper-force-merge.sh
```

The script opens a pull request as Mallory with a change to SOP-004 that
nobody signs.  Then, as the site administrator, it joins the team that may
merge and merges past the pending status.

1. Within about half a minute Carol has the email "problems found in
   demo-institute/obs-qms".  It says that SOP-004 on `main` has 0 of 3
   required signatures, and that its table names people whose signatures
   do not fit the content.
2. QA undoes the change:

   ```
   scripts/tamper-revert.sh
   ```

   This opens a pull request as Carol that puts SOP-004 back as it was
   signed.  Nobody needs to sign it: the content is again the content the
   three signatures were made for, so its status turns to success on its
   own.  Carol merges it, and gets "problems fixed".

### An administrator deletes a signature

```
scripts/tamper-delete-tag.sh
```

As the site administrator, the script lifts the protection of the
signature tags, deletes one, and protects them again.  qms-signer keeps
its own copy of every signature.  Within about half a minute it pushes the
tag back and emails QA and IT security that the tag was missing.

## Scenario 4: the auditor's view

An auditor wants to know who signed a document, and whether to believe it,
without taking qms-signer's word.

1. **The signature report.**  `qms-verify` is the checking program.  It
   needs only a copy of the repository and the *pins*: the identity of
   the first versions of the `.qms/` files, which the institute approved
   on paper when it set the system up.

   ```
   scripts/verify.sh report origin/main --doc SOP-002
   ```

   The report lists each signature on SOP-002 with every check made on
   it: the service's signature, the TSA's timestamp, the signer's role in
   the registry at that time, and "login", which is the check of
   Keycloak's reply against the confirmed key.  `scripts/verify.sh ref
   origin/main` checks every document on `main`.
2. **The audit pack** collects, for one pull request, the signatures, the
   login evidence and the entries of qms-signer's audit log:

   ```
   alias qs='docker compose exec signer-web qms-signer --config /state/config.toml'
   qs audit-report --pr 1 -o /tmp/pack
   docker compose cp signer-web:/tmp/pack ./pack
   ```

   Open `pack/audit-pack.md`.  For each signature it shows the login
   system's reply and that it was checked again.
3. **The archive** is what the institute keeps for the long term: the
   repository, the audit log, the verifier's own source code, and the
   instructions to check everything with standard tools.

   ```
   qs export /tmp/archive
   docker compose cp signer-web:/tmp/archive ./archive
   ```

   Its `VERIFY.md` explains how to run the archived verifier, and how to
   check one signature by hand with `git`, `ssh-keygen` and `openssl`.

## Checking the whole demo at once

`scripts/smoke.sh --fresh` resets the demo and runs the end-to-end tests,
which follow these scenarios by script: Scenarios 1 and 2, every case of
Scenario 3 except the password guessing, and the commands of Scenario 4.
It needs the development installation (`../README.md`, Tests) and the
`xmlsec1` program on your machine.
