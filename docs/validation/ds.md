# Design Specification: qms-signer

How qms-signer is built: its parts, the signing process, the formats of
what it records, the rules its checks apply, its data and interfaces, and
the threats it is designed against (SOP-004 Section 4.6.1).  The User
Requirements Specification (`urs.md`) says what qms-signer must do and the
Functional Specification (`fs.md`) which function meets each requirement;
this document says how.  The source code is the final word on detail, so
each part names the modules that implement it.

| | |
|---|---|
| Version validated | qms-signer `[version]`, source commit `[commit]` |

## 1. Overview

qms-signer adds Part 11 electronic signatures to controlled documents kept
as Markdown files in a git repository on Forgejo, without changing
Forgejo.  At the moment of signing it makes the signer log in again, then
records the signature as a git tag signed with the service's own key and
timestamped by an independent timestamping authority (TSA).  With the
institution login, the login system's own signed reply is kept in the
repository, and the signature counts only once a second party, the
confirmer, has recorded the key that signed it.  Before a pull
request is merged it writes each signer's name, meaning and signing time
into the document's Approvals table, so the file on `main` is the approved
copy, read directly in Forgejo.

### 1.1 Parts

- **Forgejo**, unchanged: the repository, the pull requests and the review
  discussion.  People are identified to qms-signer through Forgejo's
  OAuth2 login.
- **qms-signer**, in two processes on a server of its own:
  - the *web app* (`service/app.py`, run by gunicorn): the signing pages,
    the forced login, the enrolment page and Forgejo's webhook;
  - the *worker* (`service/worker.py`): webhook jobs, the sweep of open
    pull requests, the checks of `main` and of the signature tags, the
    Approvals-table fill, and the housekeeping (audit-log anchors, the
    Forgejo settings check, backups).  Exactly one per installation.

  Each keeps a *mirror* of every repository it looks after
  (`service/mirror.py`), so it always works from content it has fetched
  itself.  Git writes take a per-repository file lock.
- **The identity provider:** the institution login, by OIDC or SAML.
- **The confirmer** (`confirm.py`, `cli/confirm_main.py`): the
  `qms-confirm` command, run by a Forgejo Actions workflow in a repository
  of its own, on a runner the forge's administrator looks after.  It
  fetches the keys the identity provider publishes and records, in the QMS
  repository, each one that verifies a login reply (Section 3.10).  It has
  its own key, which the signing service's administrator does not hold.
- **The TSA:** an RFC 3161 timestamping authority.
- **A mail relay** for receipts, alerts and reports.
- **`qms-verify`** (`core/`, `cli/verify_main.py`): the verifier.  It needs
  only a clone of the repository, PyYAML and the `git`, `ssh-keygen` and
  `openssl` programs, so anyone can check the signatures without the
  service.  Checking a login made with SAML also needs pysaml2 and the
  `xmlsec1` program (Section 14).
- **The `.qms/` files** in the repository (Section 4): the policy, the
  signer registry, the public keys of the service and of the confirmer,
  and the TSA's certificates.

### 1.2 Source layout

| Module | Purpose |
|---|---|
| `core/gitio.py` | Running git; reading objects and refs |
| `core/docparse.py` | The Document Control list, the Approvals table, embedded images |
| `core/tablefill.py` | The canonical form, the generated table text, the table-content check |
| `core/tagformat.py` | The signature record and tag format, parsed strictly |
| `core/sshsig.py` | Signing and checking with `ssh-keygen -Y` |
| `core/tsa.py` | Requesting and checking RFC 3161 tokens with `openssl ts` |
| `core/textcheck.py` | Invisible characters and text-direction controls |
| `core/policy.py` | Reading `policy.yaml` and `signers.yaml` |
| `core/trust.py` | The genesis pins and the chain of signed `.qms/` changes |
| `core/requirements.py` | Required rows, eligibility, separation of duties |
| `core/verify.py` | The verification of a ref, a tag or a pull request |
| `core/loginevidence.py` | The login evidence object: a login reply and its intent |
| `core/loginkeys.py` | Login-system keys; ID tokens checked with `openssl`; the confirmation record |
| `core/logincheck.py` | The verifier's check of the login behind a signature |
| `core/samlreply.py` | A stored SAML Response checked with pysaml2 and `xmlsec1` |
| `core/report.py` | The signature report, Markdown and JSON |
| `cli/verify_main.py` | `qms-verify` |
| `cli/signer_main.py` | `qms-signer` |
| `confirm.py`, `cli/confirm_main.py` | The confirmer; `qms-confirm` |
| `service/config.py` | The service's configuration |
| `service/db.py`, `sessions.py` | The SQLite database; web sessions |
| `service/forgejo.py` | Forgejo's API |
| `service/mirror.py` | The mirrors and the tag sync |
| `service/ceremony.py`, `render_html.py` | The signing page; Markdown to HTML for it only |
| `service/intents.py`, `apply.py` | Intents; creating, timestamping and pushing signatures |
| `service/auth/` | The forced-login methods (`oidc.py`, `saml.py`, `forgejo_pw.py`) and lockout (`base.py`) |
| `service/evidence.py` | The evidence store; building the login evidence object |
| `service/keyconfirm.py` | Asking the confirmer, watching for confirmations, telling QA |
| `service/reconcile.py`, `fillcommit.py` | Pull request and `main` checks, comments and status; the fill commit |
| `service/audit.py`, `anchor.py` | The audit log and its anchors |
| `service/notify.py` | Email and once-per-change alerts |
| `service/forgejo_audit.py`, `backup.py`, `audit_pack.py`, `export.py` | The settings check, backups, the audit pack, the archive |
| `service/verifier_packages.py` | The package files an archive's verifier checks SAML logins with |

## 2. The signing process

The steps follow one pull request.  Alice changes SOP-002; its Approvals
table has rows for Author, Approver and QA Representative; Alice, Bob and
Carol sign them.

### Step 1: The pull request is opened or updated

Forgejo sends a webhook to `POST /hooks/forgejo`.  The web app checks its
HMAC-SHA256 signature against the webhook secret and queues a job.
Forgejo does not retry deliveries, so webhooks are only hints: the worker
also checks every open pull request every 2 minutes (`[timing]
pr_sweep_s`).  For each pull request into the controlled branch, the
worker:

1. fetches its head into the mirror;
2. finds the controlled documents it changes (Section 4.1);
3. works out each document's required rows: the rows of its Approvals
   table plus the policy's `min_roles` for its kind, read from `main`;
4. finds the valid signatures on each document's canonical form
   (Section 3.4);
5. reports the result as a bot comment, with a line per document, the
   signer and time of each signed row and a Sign link for each other row,
   and as the commit status `qms/signatures`: *pending* while signatures
   are missing or waiting for a confirmation (Step 5), *success* when
   every row is signed and every table matches, *failure* when something
   is wrong.  A new comment is posted
   only when the state differs from the last one, recognized by a hidden
   marker that carries a fingerprint of the state.

A pull request from a fork is reported as unsignable, because the fill
commit (Step 6) must be pushed to a branch of the repository itself.
Deleting or renaming a controlled document fails the status: the
retirement procedure is not supported in this version.

### Step 2: Identification

The Sign link opens qms-signer's page for the pull request.  qms-signer
identifies the person through Forgejo's OAuth2 login (scope `openid
profile read:repository`, with PKCE), learns their Forgejo account number,
checks once which configured repositories they can read, and then
discards the access token, so it can never act in Forgejo as that person.
The person gets a 30-minute session (`[service] session_minutes`) stored
in the database, so logging out ends it at once.  This identification is
not the signature.

### Step 3: The signing page and the intent

qms-signer fetches new signature tags from Forgejo, then shows every
controlled document the pull request changes, from its own mirror: the
document ID, title, revision, path, the canonical form's blob ID, a link
to the change in Forgejo, and the document as it will be signed (the
canonical form, so Name and Signature/Date appear blank).  Raw HTML is
shown as text, a source view shows the raw file, and invisible characters
are marked where they are.  Each row is shown as signed (by whom and
when), as signed and waiting for a confirmation (Step 5), as one the
person can sign, or with the reason they cannot.  A
person can sign a row when they are in the registry on `main`, hold the
row's role for the document's kind and are within their validity dates,
the row is unsigned, they have not signed another row of that role on the
document, and the separation-of-duties rules allow it.

The person ticks rows and clicks Sign.  The form carries the head commit
the page showed; if the pull request has moved on, Sign is refused.
Otherwise qms-signer creates an **intent** (`service/intents.py`): the
person, the repository and pull request, the head and base commits, the
registry and policy versions, and the ticked rows.  Its ID is the SHA-256
of that record.  It expires after 10 minutes (`[auth] intent_ttl_s`) and
is used once.  The page "You are about to sign" then lists the rows with
their meanings and offers the login methods the person may use.  (The
Sign form never leads straight to the login system: the page's
Content-Security-Policy allows forms to lead only back to qms-signer, and
browsers apply that rule to redirects that follow a form.)

### Step 4: The forced login

The person logs in again by one of the methods of Section 7.  For OIDC
and SAML the intent's ID is built into the login request, so the
identity provider's signed reply names the signing it answers.
qms-signer checks the reply, that the login is fresh, and that the person
who logged in maps, in the registry the intent names, to the person
identified in Step 2.  A login by anyone else is a failure and is
reported to QA and IT security at once.  Five failures within 15 minutes
lock the person out of signing for 30 minutes and alert QA and IT
security (`[auth] max_failures`, `failure_window_s`, `lockout_s`).

### Step 5: The signature

Everything is checked again: the pull request is open and unchanged, each
canonical form is unchanged, the registry and policy on `main` are still
the versions the intent names, the person is still eligible and the
separation-of-duties rules hold, each row is still unsigned, and the
login is no more than 2 minutes old (`[auth] max_auth_age_s`).  If
anything changed, nothing is signed.  Then, for each ticked row
(`service/apply.py`):

1. the signature record is written (Section 3.2);
2. it is signed with the service's key (`ssh-keygen -Y sign -n git`) and
   stored as an annotated tag pointing at the canonical form's blob; if
   that blob is not yet in git, qms-signer stores it;
3. the TSA timestamps the whole tag object, and the token is stored in the
   `ts/` tag.  Signing stops if the TSA's time and the record's
   `Signed-At` differ by more than the policy's `max_tsa_skew_s`;
4. with OIDC or SAML, the login evidence object is written (Section 3.9):
   the identity provider's reply and the intent, as the tag `ev/<SHA-256
   of the reply>`, one per login whichever rows it signs.  Signing stops
   if the policy does not name the login system (Section 4.1);
5. all the new tags are pushed to Forgejo in one atomic push, straight from
   their object IDs, and named in the mirror only once Forgejo has
   accepted them.  If the push fails, qms-signer asks Forgejo whether the
   tags arrived before telling the signer anything, since a reply can be
   lost after Forgejo has accepted a push.

Afterwards qms-signer runs the verifier on the new tags, writes the audit
log, posts a bot comment and updates the status, shows a receipt, and
emails one to the signer with a copy to QA.

**The confirmation.**  A signature made with OIDC or SAML counts only once
the key that signed the identity provider's reply has a confirmation
(Section 3.10).  A provider's key is confirmed once, and every later
signing with it counts at once.  When a signing pushes a reply signed by a
key with no confirmation, which happens at the first signing and each time
the provider changes its keys (`service/keyconfirm.py`):

1. qms-signer starts the confirmer's workflow through Forgejo's API, with
   the repository's name and the reply's SHA-256.  The request is only a
   nudge: it carries nothing the confirmer believes.
2. The confirmer fetches the repository, follows the trust chain from its
   own copy of the genesis pins, reads the reply from the repository,
   fetches the keys the login system named in the policy publishes now,
   and, if one of them verifies the reply, pushes a confirmation of that
   key (`confirm.py`).  It refuses, and records nothing, if none does.
3. Until then the signature is *waiting*: the signing page and the bot
   comment say so, the row is offered to no one else, and the status
   stays *pending*.  The worker looks for the confirmation every 15
   seconds, and checks the pull request again when it arrives.
4. qms-signer asks again 2 and 10 minutes after the signing (`[confirm]
   retry_after_s`), gives up 10 minutes after the last request
   (`give_up_after_s`), and emails QA either way: that a new key was
   confirmed, so QA knows a change of keys was handled, or that a login
   could not be confirmed and what to do.  A request given up on is still
   watched, and `qms-signer confirm-keys` asks again.

### Step 6: The fill commit

When every row of every controlled document in the pull request is
signed, the worker makes one commit to the pull request branch, as the
bot, that writes each signer's legal name and "Signed electronically
(*meaning*), *TSA time* UTC" into the Name and Signature/Date cells
(`service/fillcommit.py`, `core/tablefill.py`).  It is an ordinary push,
never forced; if someone pushes at the same moment, it is refused and the
check runs again.  If the cells on a fully signed pull request ever
differ from what the signatures give, the bot commits a correction.  The
worker checks the commit it has just made directly, since Forgejo updates
the pull request's head a moment after each push.

### Step 7: Merging

Branch protection on `main` allows a merge only when `qms/signatures` is
*success* and the branch is up to date with `main`, so the merged file is
exactly the signed canonical form with its table filled.  The status is
not the control, because anyone with write access can post one and a site
administrator can force a merge; Step 8 is.

### Step 8: The checks of `main` and of the tags

Every 15 minutes (`[timing] main_check_s`) the worker:

1. checks that every controlled document on `main` has a complete, valid
   set of signatures for its canonical form and an Approvals table that
   matches them exactly, and emails QA about unsigned content or a
   mismatched table;
2. checks that every `sig/`, `ts/`, `ev/`, `audit/` and `loginkey/` tag in
   its mirror is still in Forgejo.  The mirror never deletes or replaces
   such a tag.  A tag missing from Forgejo is pushed again and reported,
   except a `loginkey/` tag, which only the confirmer's account may push
   and so is only reported; a tag that differs in Forgejo is reported and
   the mirror's copy kept.  QA and IT security are emailed.

Alerts are sent once per change of state (the `alerts` table).

### Several documents and one login

Each controlled document has its own required rows and signatures, and
separation of duties is checked per document.  One status covers the
pull request, and one fill commit fills every table.  One forced login
can cover every row the person ticked in one pull request; each row still
gets its own pair of tags, which records the batch (`Intent: <id>;
batch=k/n`).  `[auth] max_items_per_reauth` can limit this, down to one
row per login.

## 3. Formats

### 3.1 Tag names

- Signature tag: `sig/<DOC-ID>/<blob40>/<role-slug>/<person-id>`, where
  `<blob40>` is the blob ID of the document's canonical form.  It is an
  annotated tag pointing at that blob, signed with the service's key.
- Timestamp tag: `ts/<same suffix>`, an unsigned annotated tag pointing at
  the signature tag.  Its message is the single line `RFC3161-Token:
  <base64 DER>`.
- Anchor tag: `audit/<YYYY-MM-DD>` (Section 3.8).
- Login evidence tag: `ev/<SHA-256 of the reply>`, an unsigned annotated
  tag pointing at the login evidence object (Section 3.9).
- Confirmation tag: `loginkey/<method>/<SHA-256 of the key>`, an annotated
  tag signed with the confirmer's key, pointing at the confirmation
  record (Section 3.10).

Tags are protectable in Forgejo and travel in one atomic push.

### 3.2 The signature record

The record is the signature tag's message, written by `core/tagformat.py`
and parsed strictly by the verifier:

```
Signature-Version: 2
Document: SOP-002
Title: Document and Records Controls Procedure
Revision: 4
Path: SOP-002--Document_and_Records_Controls_Procedure.md
Canonical-Form: approvals-v1
Blob: <blob40 of the canonical form>
Content-SHA256: <hex64 of the canonical form>
Asset: media/qm-fig1.png <blob40> sha256:<hex64>      (zero or more)
Role: Approver
Meaning: Approval
Statement: I approve this document for use.
Signer: Bob Jones <bob@example.edu>
Signer-Id: p-bob
Forge-Account: bob; id=8
Signed-At: 2026-10-26T14:03:15Z
Pull-Request: https://forge.example.edu/institute/qms/pulls/42
Head-Commit: <sha40>
Base-Commit: <sha40>
Registry: .qms/signers.yaml <blob40>
Policy: .qms/policy.yaml <blob40>
Auth-Method: oidc
Auth-Subject: iss=https://login.example.edu/realms/inst; sub=f3c2...
Auth-Time: 2026-10-26T14:02:58Z
Auth-Evidence: sha256:<hex64 of the raw ID token or SAML Response>
Intent: 6f0d...; batch=2/3
Service: qms-signer 0.1.0; key=SHA256:...
```

Rules:
- `Signature-Version` is `2`.  Version 1, which did not require the login
  check of Section 6, is not accepted.
- Values are single-line printable text; `-----BEGIN` is rejected, because
  git splits off a signature at the last armor line.
- No key may be duplicated or unknown; keys appear in the order shown;
  `Revision` and `Asset` are optional, and `Asset` lines are sorted by
  path.
- The document ID matches the policy's regular expression for its kind, or
  is one of the four fixed IDs of Section 3.6.
- Signing is refused while the Revision or Effective date in the Document
  Control list is still the placeholder `_(assigned on release)_`.
- Signing is refused, and a signature does not count, if the content
  contains a text-direction control (U+202A to U+202E, U+2066 to U+2069).
  Other invisible characters are shown as warnings only.
- `Head-Commit` is the pull request commit the signer was shown.
  `Base-Commit` is the commit of `main` the registry and policy were read
  from; the verifier does not check it.
- `Asset` lines cover the images the document embeds.  Links are not
  covered.
- `Content-SHA256` removes reliance on SHA-1 blob IDs alone.

**Login fields.**  `Auth-Subject` must be one of the signer's identities
in the registry the record names:

| Method | `Auth-Subject` | `Auth-Evidence` |
|---|---|---|
| OIDC | `iss=<issuer>; sub=<subject>` | `sha256:` and the SHA-256 of the raw ID token |
| SAML | `issuer=<IdP entity ID>; nameid=<persistent NameID>`, or `issuer=<IdP entity ID>; attribute=<name>; value=<value>` | `sha256:` and the SHA-256 of the raw Response |
| Forgejo password | `user_id=<Forgejo account number>` | `none; otp_supplied=yes` or `none; otp_supplied=no` |

`Auth-Time` is the login time the identity provider reports (OIDC
`auth_time`, SAML `AuthnInstant`); with the Forgejo password method, it is
when qms-signer checked the password.  With OIDC and SAML, `Intent` holds
the intent's whole ID, the SHA-256 of the intent in the login evidence
object.

### 3.3 The document header

A controlled document's ID, title, revision and effective date come from
its Document Control list: the four items `- Document ID: `, `- Title: `,
`- Revision: ` and `- Effective date: `, in that order, directly after the
line `**Document Control**` and before the first `## ` heading.  Front
matter is not read.

### 3.4 Canonical forms

What `Blob` and `Content-SHA256` cover, named in every record
(`Canonical-Form:`) so that a later rule cannot change how old signatures
are read:

- **`approvals-v1`** (controlled documents): the file exactly as it is,
  except that in each data row of the Approvals table the text of the
  Name cell and of the Signature/Date cell is replaced by two spaces,
  giving `| <role> |  |  |`.  The Approvals table is the one table
  directly after the line `**Approvals**`, with the header `| Role | Name
  | Signature / Date |`, before the first `## ` heading; there must be
  exactly one.  Cells may not contain `|`.  The Role cells are signed.
- **`whole-file`** (the `.qms/` files): the file exactly as it is.

### 3.5 Approvals table content

Checked on `main`, and on a pull request whose rows are all signed:
- every row is blank in both columns or filled in both;
- a row that a valid signature fills must be filled, and a row may be
  blank only where no valid signature fills it (spaces inside a cell are
  ignored);
- a filled Name cell is the legal name, in the registry version the record
  names, of the person whose signature fills that row;
- a filled Signature/Date cell is exactly `Signed electronically
  (<Meaning>), <TSA time as YYYY-MM-DD HH:MM:SS> UTC`;
- rows of the same role are filled in TSA-time order.

Anything else fails, so these cells can never hold free text.

### 3.6 The `.qms/` files as signed documents

The four `.qms/` files are controlled files of the built-in kind
`qms-config`.  They have no ID, title, revision or Approvals table; each
changed file is signed on its own with `Canonical-Form: whole-file`.
Their document IDs are fixed: `QMS-POLICY`, `QMS-SIGNERS`,
`QMS-ALLOWED-SIGNERS` and `QMS-TSA-ROOTS`.  Their required roles come from
the policy's `min_roles` for `qms-config` (by default one QA
Representative); a policy that leaves this empty is rejected.  The signing
page shows them as source text.

### 3.7 The evidence store

For each OIDC or SAML signing, qms-signer keeps the identity provider's
signed reply in `<state>/evidence/<method>/<sha256>.json`, named by the
SHA-256 the record's `Auth-Evidence` states, written once with mode
`0600` and never changed (`service/evidence.py`).  With an OIDC ID token
it keeps the provider's keys (JWKS) as fetched at that moment, since
providers rotate their keys; with a SAML Response, the request ID, the
provider's metadata, and qms-signer's entity ID and assertion consumer
address.

The store is the service's working copy.  The verifier, the audit pack
and the archive do not rely on it: the reply that counts is the one in
the repository (Section 3.9), and the keys that count are the ones the
confirmer recorded (Section 3.10).  The service uses the stored keys only
to work out which key signed a reply, so that it knows whether to ask the
confirmer.

### 3.8 Audit-log anchors

An anchor is a small record stored as a blob in each repository:

```
QMS-Audit-Anchor: 1
Entry: <number of the latest audit entry>
Hash: <hex64 hash of that entry>
Made-At: <time>
Service: qms-signer <version>; key=SHA256:...
```

The tag `audit/<YYYY-MM-DD>` points at it.  Its message is the line
`RFC3161-Token: <base64 DER>` with the TSA's token over the record, and
the tag is signed with the service's key.  It is pushed to every
repository qms-signer looks after and emailed to QA
(`service/anchor.py`).

### 3.9 The login evidence object

For each OIDC or SAML login that signs, one JSON object is stored as a
blob in the repository, under the tag `ev/<SHA-256 of the reply>`
(`core/loginevidence.py`):

```json
{
  "intent": "<the intent, as the exact text whose SHA-256 is its ID>",
  "method": "oidc",
  "reply": "<the raw ID token, or the raw SAML Response>",
  "request": {"acs_url": "...", "id": "...", "sp_entity_id": "..."},
  "version": 1
}
```

- `reply` is the identity provider's reply exactly as received, whatever
  it holds; nothing is removed from it.  Its SHA-256 names the tag and is
  the `Auth-Evidence` of each signature made at that login.
- `intent` is the intent of Step 3 as exact text.  Its SHA-256 is the ID
  in each signature's `Intent` line and, with OIDC, the reply's `nonce`;
  with SAML the ID is the start of the request's ID, which the Response
  names.  It lists each document, canonical-form blob and role ticked.
- `request` is present for SAML only: the request's ID and qms-signer's
  entity ID and assertion consumer address, which a Response is checked
  against.  Each is also stated inside the signed assertion.
- The wrapper is parsed strictly (no unknown, missing or repeated keys).
  The object has no signature of its own: the hashes in the signed and
  timestamped signature tags fix the reply and the intent, and the
  identity provider's signature covers the reply.

The object is in the repository, not only on the server, so that anyone
with a clone can check a login, and so that whoever runs the server
cannot alter or withhold it.  It holds the personal data the identity
provider puts in its replies (`docs/login-system-requirements.md`).

### 3.10 The confirmation of a login-system key

A confirmation is the confirmer's record that the identity provider
published a key and that the key verifies a login reply
(`core/loginkeys.py`).  The record is a blob:

```
QMS-Login-Key: 1
Method: oidc
Issuer: https://login.example.edu/realms/inst
Key-Id: <the key's ID at the provider, or none>
Key-SHA256: <hex64 of the key>
Source: <the address the key was fetched from>
Seen-At: <time>
Reply: sha256:<hex64 of the reply it verified>
Policy: .qms/policy.yaml <blob40 of the policy in force>
Confirmer: qms-confirm <version>; key=SHA256:...

-----BEGIN PUBLIC KEY-----
...
-----END PUBLIC KEY-----
```

- With OIDC the key is a public key (SubjectPublicKeyInfo); with SAML it
  is the provider's signing certificate (`-----BEGIN CERTIFICATE-----`).
  `Key-SHA256` is the SHA-256 of its DER encoding.
- The tag `loginkey/<method>/<Key-SHA256>` points at the record.  Its
  message is the line `RFC3161-Token: <base64 DER>` with the TSA's token
  over the record, and the tag is signed with the confirmer's key, under
  the principal `qms-login-confirmer` and the namespace `qms-login-key`
  (Section 4.3).
- There is one confirmation per key, made the first time the key is seen.
  Confirmations are never removed: a key the provider has since retired
  still verifies the replies it signed.
- The confirmer trusts the provider's address by its TLS certificate, and
  takes the address from the policy in force, never from the request.

## 4. The `.qms/` files

They are read from `main` only, never from the pull request being
signed, and changed only by pull request, signed as in Section 3.6
(`core/policy.py`).

### 4.1 `policy.yaml`

```yaml
version: 1
kinds:
  qm:  {paths: ["QM-*.md"],  id_regex: "QM-[0-9]{3}"}
  sop: {paths: ["SOP-*.md"], id_regex: "SOP-[0-9]{3}"}
roles:
  - {name: Author, slug: author, meaning: Authorship,
     statement: "I wrote or revised this document ..."}
  - {name: Approver, slug: approver, meaning: Approval,
     statement: "I approve this document for use."}
  - {name: QA Representative, slug: qa-representative,
     meaning: QA Approval, statement: "..."}
min_roles:
  qm:         {QA Representative: 1}
  sop:        {QA Representative: 1}
  qms-config: {QA Representative: 1}
separation_of_duties: [[Author, QA Representative]]
one_row_per_person: false
methods_allowed: [oidc, saml, forgejo]
max_tsa_skew_s: 120
login_systems:
  - {method: oidc, issuer: "https://login.example.edu/realms/inst",
     client_id: qms-signer}
  - {method: saml, entity_id: "https://login.example.edu/idp",
     metadata_url: "https://login.example.edu/idp/metadata",
     sp_entity_id: "https://qms-signer.example.edu/saml"}
```

- `kinds`: which files are controlled documents, of what kind, and the
  form of their IDs.  Path patterns match the whole path from the
  repository root, case-sensitively: `*` matches any characters except
  `/`, `**` matches across folders, `?` matches one character other than
  `/`.  A path matching two kinds is an error.
- `roles`: each role's slug (used in tag names), meaning and statement.
- `min_roles`: rows every document of a kind needs, whatever its table
  says, so a pull request cannot delete its own QA row.
- `separation_of_duties`: pairs of roles one person may not both fill on
  one document.  Nobody fills two rows of the same role;
  `one_row_per_person` also stops one person filling rows of different
  roles.
- `methods_allowed`: the login methods the policy permits.
- `max_tsa_skew_s`: the largest difference allowed between the TSA's time
  and `Signed-At`, and the allowance for clock differences in the check
  of the login time (Section 6).
- `login_systems`: the identity providers whose logins count, and the
  name each knows qms-signer by.  For OIDC, the issuer and qms-signer's
  client ID; the keys are found from the issuer's discovery document.
  For SAML, the provider's entity ID, the address of its metadata, and
  qms-signer's entity ID.  Being in the policy, the list is changed only
  by a signed pull request, so whoever runs the service cannot point it,
  or the confirmer, at a login system of their own.  A method is offered
  for signing only if the service's configuration and this list name the
  same login system.

### 4.2 `signers.yaml`, the signer registry

```yaml
version: 1
people:
  - id: p-bob
    legal_name: Bob Jones
    email: bob@example.edu
    forge: {user_id: 8, username: bob}
    identities:
      - {method: oidc, iss: "https://login.example.edu/realms/inst",
         sub: "f3c2..."}
      - {method: saml, issuer: "https://login.example.edu/idp",
         nameid: "..."}          # or attribute: <name>, value: <value>
    roles:
      - {role: Approver, kinds: [qm, sop]}
    training_ref: TR-bob
    credentials_ref: CV-bob
    valid_from: 2026-01-01T00:00:00Z
    valid_until: null          # or when their signing rights end
revoked:
  - {id: p-bob, since: 2026-11-02T09:00:00Z, reason: "..."}  # until: optional
```

- Each identity maps to exactly one person.  Emails and usernames are
  never identity keys.
- A role counts only for the kinds of document listed with it; a kind the
  policy does not define, other than `qms-config`, is an error.
- `valid_until` is the normal end of someone's signing rights and leaves
  their earlier signatures valid.  `revoked` is for misused credentials:
  a signature by that person whose TSA time falls at or after `since`
  (and before `until`, if given) is invalid, and the verifier reads this
  list from the current registry, not from the version the record names.
- qms-signer never writes the registry; `/enroll` shows a person their
  Forgejo account number and institution-login identity, after a forced
  login, for QA to copy into a registry change.

### 4.3 `allowed_signers` and `tsa-roots.pem`

`allowed_signers` holds two kinds of public key in OpenSSH's format, each
with `valid-after` (and `valid-before` when a key is retired):
- the service's key, with the principal `qms-signing-service` and
  `namespaces="git"`;
- the confirmer's key, with the principal `qms-login-confirmer` and
  `namespaces="qms-login-key"`.

`ssh-keygen` accepts a signature only in a namespace its key's line
allows, so neither key can do the other's work: a confirmation signed
with the service's key does not verify.
`tsa-roots.pem` holds the trusted TSAs' root certificates; old roots are
kept.

## 5. The trust model

- **The genesis pins.**  The service's configuration (`[[repo]]`) and the
  verifier's pins file name a genesis commit and the blob IDs of the four
  `.qms/` files as first approved, on paper, in the genesis record.  They
  are kept outside the repository, so that whoever can change the
  repository cannot also change them.
- **The chain.**  A newer version of a `.qms/` file on `main` is believed
  only if it was signed under the versions in force just before it: its
  records name the registry and policy then in force, and are checked
  with the keys and TSA roots then in force (`core/trust.py`).
  - An unsigned change leaves the earlier versions in force, and the check
    of `main` fails until the file is put back or signed.  A later
    signature makes it count from the commit where it appeared.
  - A deleted file, or a signed change that would leave the configuration
    unusable, is never believed.
  - Of two `.qms/` changes prepared together, the one merged second must
    be signed again after the first is merged.
  - The trusted versions are not stored: the service and the verifier work
    out the chain from git on every check.
- **Required rows** are the Approvals-table rows plus `min_roles` for the
  document's kind.  A document whose table lacks a row the policy requires
  can never be complete; the author adds the row and the document is
  signed again.
- **Separation of duties** is checked per document, as in Section 4.1.  If
  one person's signatures would break a rule, the later one by TSA time is
  not counted and is reported.  Signatures beyond the number of rows of
  their role are likewise not counted, in TSA-time order.

## 6. The verification

`qms-verify` and the service apply the same rules (`core/verify.py`):

- **Service signature:** the tag points at a blob equal to the canonical
  form of the document at the ref.  The signature is checked with
  `ssh-keygen -Y verify -n git -I qms-signing-service -O
  verify-time=<TSA time>` against `allowed_signers`, so a retired key is
  judged at the time of signing, not at the tagger date, which is the
  service's own claim.  The key must be the one the record names.
- **Timestamp:** the token is checked with `openssl ts -verify -data <tag
  object> -attime <TSA time>`, since TSA certificates expire.  Its message
  imprint uses SHA-256, SHA-384 or SHA-512, the `ts/` tag carries only the
  token line, and the gap between the TSA time and `Signed-At` is within
  the policy's `max_tsa_skew_s`.
- **Record:** the grammar of Section 3.2; Path, Document, Revision and
  assets match the file; Meaning and Statement match the policy the record
  names; the registry and policy blobs are in the trusted chain; the
  person was valid at TSA time, not revoked, and held the row's role for
  the document's kind in the registry the record names.
- **Login** (`core/logincheck.py`; OIDC and SAML only): the login
  evidence object named by `Auth-Evidence` is in the repository and holds
  a reply with that SHA-256; its intent has the ID in the `Intent` line,
  names the signer and lists this document, canonical-form blob and role;
  the reply verifies with a key that has a valid confirmation (Section
  3.10), for a login system that the policy the record names lists, and
  was made out to qms-signer and for this intent; it names the person in
  `Auth-Subject` and the time in `Auth-Time`; and that time is not before
  the intent's creation nor after the TSA time, within `max_tsa_skew_s`.
  A confirmation is valid if its record parses, its tag is named for the
  key, its TSA token verifies, and the confirmer's signature verifies at
  the TSA's time against `allowed_signers`; its issuer must be the
  reply's.  The policy and address it names record what the confirmer
  went by and are not judged.  An ID token is checked with `openssl` alone (RSA,
  RSA-PSS, ECDSA and Ed25519 signatures; the algorithm must suit the
  key's type); a SAML Response with pysaml2 and `xmlsec1`
  (`core/samlreply.py`), against metadata naming the one confirmed
  certificate.  A reply's validity window, long past, is not checked.
  When everything holds except that no confirmed key verifies the reply,
  the signature is reported as waiting; it is not valid.  With the Forgejo
  password method there is nothing to check, and the report says so.
- **Rows:** separation of duties holds and each required row has a
  distinct valid signer, as in Section 5.
- **Table:** the Approvals table follows Section 3.5.  On a pull request
  still collecting signatures it is not checked, since the fill commit
  overwrites it.

The result is reported per document, with every check and its outcome; a
failed check is printed as a failure, never left out (`core/report.py`).

## 7. The forced-login methods

**Rules common to all methods** (`service/auth/base.py`):
- the login time must lie between the intent's creation less 60 s and now
  plus 60 s (`[auth] auth_skew_s`, which `check-config` requires to be no
  larger than the policy's `max_tsa_skew_s`, so that the verifier accepts
  what the service accepts);
- the signatures are applied within 2 minutes of the login;
- a failure is a wrong password or code, an access token typed as a
  password, or a login by someone else (also reported at once).  A login
  cancelled at the identity provider does not count, nor does a login the
  provider did not make fresh (refused as a sign of a misconfigured login
  system), nor a reused authenticator code (refused);
- passwords and tokens are never logged.

**OIDC** (`auth/oidc.py`, joserfc):
- the request has `prompt=login`, `max_age=0`, PKCE, and the intent's ID
  as the nonce;
- offered only to people whose registry entry has an identity at this
  provider;
- the ID token is checked against the provider's keys, with `iss`, `aud`,
  `azp`, `exp` and `nonce` checked, and `auth_time` checked by qms-signer
  itself;
- optional `require_amr_any` or `require_acr` demand a second factor;
- the raw ID token goes into the repository with the signatures (Section
  3.9), and into the evidence store with the keys (Section 3.7).

**SAML** (`auth/saml.py`, pysaml2 with the `xmlsec1` program):
- the request has `ForceAuthn="true"` and the ID `_<intent ID>-<16 hex>`,
  so the signed Response names the signing it answers;
- offered only to people whose registry entry has an identity at the
  provider named by `idp_entity_id`, which its metadata and every Response
  must also name;
- the Response is checked for `InResponseTo`, a signed assertion,
  audience, issuer, `AuthnInstant`, and optionally an
  `AuthnContextClassRef` (`require_authn_context`);
- the person is the attribute named by `subject_attribute`, or else a
  persistent NameID; a transient NameID is refused;
- requests in progress (`saml_requests`, each used once) and accepted
  assertions (`saml_seen`, never accepted twice) are stored by qms-signer;
- the Response arrives as a cross-site POST, which carries no session
  cookie, so the assertion consumer service (`/auth/saml/acs`) only holds
  it against the request it names and redirects to
  `/auth/saml/finish/<request ID>`, where every check runs for the person
  logged in;
- a Response saying the login was cancelled or refused does not count
  towards the lockout; a badly signed one does;
- the Response goes into the repository with the signatures (Section 3.9)
  and into the evidence store (Section 3.7).  qms-signer publishes its own
  metadata at `/auth/saml/metadata`.

**Forgejo password** (`auth/forgejo_pw.py`; the policy may forbid it):
- the form asks for the username (not pre-filled), the password and, if
  enrolled, a two-factor code; the username must equal the identified
  Forgejo login and contain no `@`;
- the password must not be empty or `x-oauth-basic`, and a probe with the
  password as a bearer token must fail, because Forgejo accepts a token in
  the password slot and then skips the two-factor check;
- `GET /api/v1/user` with Basic authentication, and `X-Forgejo-OTP` if a
  code was given, must return the identified account, with a login source
  in `[auth.forgejo] allowed_source_ids` (by default `[0]`, local
  accounts);
- each accepted code is remembered for 5 minutes per account and refused
  if typed again, since Forgejo's Basic authentication does not record
  used codes;
- there is no third-party evidence, and the record states only whether a
  code was supplied.

## 8. Service data

The database is SQLite in the state folder (`service/db.py`):

| Table | Holds |
|---|---|
| `intents` | Intents, their state and expiry |
| `auth_flows` | OIDC logins in progress |
| `saml_requests`, `saml_seen` | SAML requests in progress; assertions already accepted |
| `totp_used` | Authenticator codes accepted in the last 5 minutes |
| `failures`, `locks` | Failed logins; lockouts |
| `queue` | Jobs from webhooks |
| `sessions` | Web sessions |
| `alerts` | What each check last reported |
| `key_requests` | Each login reply pushed: its key, and whether the key is confirmed, awaited or given up on |
| `audit` | The audit log |

**The audit log** (`service/audit.py`) has one entry per event, each with
its time, event and data as JSON, the previous entry's hash, and its own
hash: the SHA-256 of the previous hash followed by the entry's canonical
JSON.  The first entry's previous hash is 64 zeros.  Events:
`identify`, `intent`, `reauth.ok`, `reauth.fail`, `lockout`, `unlock`,
`signature.created`, `signature.unverified`, `table.filled`, `push.fail`,
`push.unconfirmed`, `anomaly.tag_missing`, `anomaly.tag_changed`,
`anomaly.unsigned_on_main`, `anomaly.table_mismatch`, `anchor`,
`forgejo.audit`, `backup`, `export`, `login_key.asked`,
`login_key.confirmed`, `login_key.unconfirmed` and
`login_key.asked_again`.  `qms-signer audit-verify` checks
the chain and compares it with every anchor (Section 3.8), so a log
rewritten before the latest anchor is detected even with its chain
rebuilt.

The audit log is kept on the server, not in the repository, because it
holds failed logins and other personal data.

## 9. Interfaces

### 9.1 Web routes

| Route | Purpose |
|---|---|
| `GET /` | Home page; with no repository configured, a link to enrolment |
| `GET /login`, `GET /auth/forgejo/callback`, `POST /logout` | Identification through Forgejo |
| `GET /r/<owner>/<repo>/pulls/<n>` | The signing page |
| `GET /r/<owner>/<repo>/blob/<sha>` | A document from the mirror, rendered or as source |
| `POST /r/<owner>/<repo>/pulls/<n>/intent` | Create an intent (CSRF-protected) |
| `GET /intent/<id>` | "You are about to sign" |
| `GET /intent/<id>/oidc`, `GET /auth/oidc/callback` | Forced OIDC login |
| `GET /intent/<id>/saml`, `POST /auth/saml/acs`, `GET /auth/saml/finish/<request ID>` | Forced SAML login |
| `GET /auth/saml/metadata` | qms-signer's SAML metadata |
| `GET`, `POST /intent/<id>/forgejo` | The Forgejo password form |
| `GET /intent/<id>/apply`, `GET /intent/<id>/receipt` | Apply the signatures; the receipt |
| `GET /enroll`, `/enroll/oidc`, `/enroll/saml` | Identity values for the registry, after a forced login |
| `GET /status/<owner>/<repo>/pulls/<n>` | The commit status's link |
| `POST /hooks/forgejo` | Forgejo's webhook, HMAC-checked, answered with 202 |
| `GET /healthz` | Health: the database and each mirror |

Pages carry a Content-Security-Policy that allows forms to lead only back
to qms-signer; session cookies are HTTP-only, `SameSite=Lax` and, behind
HTTPS, secure.

### 9.2 Other systems

- **Forgejo:** the API and git over HTTPS as the bot (token scopes
  `write:repository` and `write:issue`, passed to git in environment
  variables, never on the command line or in a configuration file); the
  OAuth2 login; the webhook.  Signatures are always read from git, never
  from Forgejo's tag list.  The settings check uses a separate read-only
  token (`read:repository`, `read:organization`, `read:user`).
- **Identity provider:** OIDC discovery, keys and token endpoints; SAML
  metadata and the HTTP-Redirect and HTTP-POST bindings.  The confirmer
  fetches the discovery document and keys, or the metadata, on its own.
- **The confirmer's workflow:** started by the bot with Forgejo's
  workflow-dispatch API, with the inputs `repository` and `reply`.  The
  bot belongs to a team that may use the Actions unit of the confirmer's
  repository and nothing else (Section 12, item 13).
- **TSA:** RFC 3161 requests over HTTP(S); several URLs are tried in turn.
- **Mail relay:** SMTP, without authentication or STARTTLS.

### 9.3 Command-line tools

| Command | Purpose |
|---|---|
| `qms-verify ref`, `tag`, `report`, `trust` | Check a ref, one tag, the signature report, the `.qms/` chain |
| `qms-verify trust --init` | Print the genesis pins for a commit |
| `qms-verify fill`, `clear` | Write or blank an Approvals table from the signatures |
| `qms-signer serve`, `worker` | The web app; the worker |
| `qms-signer check-config` | Read and check the configuration |
| `qms-signer audit-verify`, `anchor` | Check the audit log; anchor it now |
| `qms-signer forgejo-audit` | Check Forgejo's settings |
| `qms-signer audit-report` | The audit pack |
| `qms-signer export` | The archive |
| `qms-signer backup` | A backup now |
| `qms-signer unlock` | End a lockout |
| `qms-signer confirm-keys` | Ask the confirmer again about the keys it could not confirm |
| `qms-signer verifier-packages` | Download the package files an archive's verifier checks SAML logins with |
| `qms-confirm` | Confirm the key that signed one login reply (run by the confirmer's workflow) |

`qms-verify` reads the genesis pins from `--pins` or `QMS_VERIFY_PINS`:

```toml
genesis_commit = "<sha40>"
[blobs]
".qms/policy.yaml" = "<blob40>"
".qms/signers.yaml" = "<blob40>"
".qms/allowed_signers" = "<blob40>"
".qms/tsa-roots.pem" = "<blob40>"
```

## 10. Configuration

`/etc/qms-signer/config.toml` (`service/config.py`; the annotated example
is `deploy/config.example.toml`).  Secrets are in separate files.

| Section | Settings |
|---|---|
| `[service]` | Public address, state folder, session key file, session length |
| `[forgejo]` | Public and internal addresses; bot account, token file, webhook secret file; OAuth2 client ID and secret file |
| `[[repo]]` | Each repository: name, controlled branch, genesis pins.  With none, qms-signer only enrols signers |
| `[signing]` | Key file, principal, tagger |
| `[tsa]` | TSA URLs |
| `[auth]` | Methods enabled; intent lifetime, login age and clock skew; lockout limits; `max_items_per_reauth` |
| `[auth.oidc]`, `[auth.saml]`, `[auth.forgejo]` | Each method's settings (Section 7) |
| `[notify]` | Mail relay, sender, QA and IT security addresses |
| `[timing]` | Pull request sweep and `main` check intervals |
| `[audit]` | `anchor_interval_days`, `anchor_only_with_activity` |
| `[forgejo_audit]` | `interval_days`, `token_file` |
| `[backup]` | `interval_days`, `folder`, `keep` |
| `[confirm]` | The confirmer's repository, workflow and account; `retry_after_s`, `give_up_after_s` |

The confirmer has no configuration file.  Its settings are in its
workflow (`deploy/confirm/confirm.yml`): the forge's address, its
account, the TSA and the `qms-confirm` command.  Its key and token are
secrets of its repository, which also holds its copy of each QMS
repository's genesis pins.

## 11. Operations and audit tools

- **Anchors** (`service/anchor.py`): at most once per
  `anchor_interval_days`, and with `anchor_only_with_activity` only when
  the log has entries other than housekeeping (`anchor`, `forgejo.audit`,
  `backup`) since the last anchor.  `0` switches them off.
- **Forgejo settings check** (`service/forgejo_audit.py`): for each
  repository, the owner, the bot's access, tag and branch protections,
  the webhook and the merge settings, compared with Section 12; Forgejo's
  clock (within 60 s); other repositories in the organization holding
  `.qms/` files or writable by the bot; and the items only a person can
  check.  Run every `interval_days` with the read-only token, and by hand.
  The report is emailed to QA.
- **Backups** (`service/backup.py`): every `interval_days`, a folder with
  a consistent copy of the database, the evidence store, a git bundle of
  each mirror, the configuration and a SHA-256 manifest; `keep` are kept.
  The signing key and the secrets are left out.
- **Audit pack** (`service/audit_pack.py`): selected by document, pull
  request, person or dates; each signature in scope with its login
  checked again as the verifier checks it (Section 6), naming the
  confirmed key; the
  whole log's chain and anchors; the log extract, as a table and as CSV;
  and the signature report per document.
- **Archive** (`service/export.py`): every repository, or those named with
  `--repo`, each with a git bundle of every ref (including each pull
  request's commits), the documents on `main` as plain files, the
  signature report as Markdown and JSON, and the pins, key and TSA roots;
  the whole audit log and its status; the evidence store; the verifier's
  source with PyYAML's pure-Python code, and optionally the container
  image; `README.md` and `VERIFY.md` (how to check by hand); and a SHA-256
  manifest timestamped by the TSA.  No archive is written if the TSA
  cannot be reached.  When a repository uses a SAML login, the archive
  also holds the package files its verifier needs for SAML replies:
  pysaml2 and everything it depends on, at the versions the service ran,
  for Linux on x86-64 and ARM, with each file's SHA-256
  (`service/verifier_packages.py`).  They are downloaded once per
  installation or upgrade with `qms-signer verifier-packages`, and
  `VERIFY.md` says how to unpack them, with no network, and what system
  they were made on.

A backup or settings check that fails is recorded, emailed to QA, and
tried again after its interval.  An anchor that cannot be made is logged
and tried again at each check, without an email.

## 12. Forgejo settings required

1. The repository is owned by an organization and is not a mirror.
2. The bot account is not an administrator, has write access to the
   repositories qms-signer looks after only, and a token with the scopes
   `write:repository` and `write:issue`.
3. Tags `sig/*`, `ts/*`, `ev/*` and `audit/*` are protected, with the bot
   as the only account allowed.
4. Branch protection on `main`: no push, the status `qms/signatures`
   required, merging blocked while the branch is outdated, applied to
   administrators; optionally a merge allowlist.
5. A webhook to `/hooks/forgejo`: type Forgejo, `application/json`, a
   secret of 32 random bytes or more, events Push, Pull request and Pull
   request synchronized; `[webhook] ALLOWED_HOST_LIST` includes
   qms-signer's host.
6. `[oauth2] ENABLED`, and qms-signer's OAuth2 application with exactly its
   redirect URI.
7. `ENABLE_BASIC_AUTHENTICATION` only if the Forgejo password method is
   used.
8. NTP on every host.
9. Separate administrators, where possible, for Forgejo, the signing
   server and its key, and the identity provider.
10. Merge styles "Rebase then fast-forward" and "Fast-forward only" off,
    because they would put a pull request's draft commits on `main`
    itself; "Delete pull request branch after merge by default" on.
11. Actions are off for each repository qms-signer looks after: a
    workflow there could be started by a tag the bot pushes.
12. Tags `loginkey/*` are protected, with the confirmer's account as the
    only account allowed.
13. In the confirmer's repository, the bot is in one team with write
    access to the Actions unit and to nothing else, and is not a
    collaborator: it sees the repository, to start its workflow, but
    cannot read its files, push to it or administer it.  The confirmer's
    runner serves only that repository,
    on a machine the signing service's administrator does not
    administer, and the confirmer's key and token are secrets of that
    repository only.

## 13. Threats considered

| Actor | Main control | Residual risk |
|---|---|---|
| Service key custodian (whoever administers the signing server) | With OIDC and SAML, a signature counts only with the identity provider's signed reply in the repository, bound to the intent and verified with a key the confirmer recorded; the confirmer's key and runner are out of the custodian's reach; the list of login systems is in the signed policy; audit log anchored daily; receipts | With the Forgejo method there is no third-party evidence, so the custodian alone can sign as anyone (the policy can forbid the method); where the provider reports only its reply time (Keycloak's SAML), that a password was typed rests on validation |
| Service key custodian together with the forge's administrator (or one person who is both) | None: together they hold the service's key and the confirmer's key | They can record a key of their own and sign as anyone.  This is the collaboration of two that 21 CFR 11.200(a)(3) allows for; item 9 of Section 12 keeps the roles apart |
| Forge administrator alone (holds the confirmer's key) | A confirmation is not a signature: a signature also needs the service's key, a TSA token and a registry entry | They can confirm a key of their own, which signs nothing without the service's key |
| Identity-provider administrator | Separate from the other two administrators; receipts to the signer and QA | They can log in as anyone, here as in every system that relies on the institution login; the signer's receipt reveals it |
| A login-system key that was stolen and then withdrawn | Confirmations are made from the keys published at the time | A confirmation is never withdrawn, and the verifier does not know when a key was withdrawn: a reply forged with a stolen key that already has a confirmation verifies.  The forger also needs the service's key.  Recording withdrawals is planned |
| Forgejo site administrator or organization owner | The check of `main`, the tag check and restore, receipts; the policy can forbid the Forgejo method | Unsigned content, even with a hand-typed table, can sit on `main` for up to 15 minutes before QA is alerted |
| Anyone with write access (fake status, dropped rows, typed table, registry edit in a pull request, crafted titles) | The status is advisory; `min_roles` and the registry come from `main`; the table must match the signatures; strict record grammar; only service-signed tags count; protected tags | Up to 15 minutes before detection |
| Stolen Forgejo session | Forced login mapped to the same person; login-source allowlist; token probe; lockout | A session can lead to an email change, a password reset and a Forgejo-method signature; the receipt reveals it |
| Network attacker | TLS; webhook HMAC (a hint only); ID-token, SAML and TSA checks | Denial of service |
| Pull request author ("what you see is what you sign") | No raw HTML, a source view, invisible characters marked, text-direction controls refused, `Asset` lines | Signer inattention |
| QA Representative (sole signer of `.qms/` changes by default) | Genesis record signed by the director and QA; every change is a pull request, recorded in the audit log | QA alone can change the registry or the policy; an institute wanting two-person control adds Approver to `min_roles` for `qms-config` |

## 14. Dependencies

- Python 3.12 or later.  The verifier needs PyYAML only, plus pysaml2 to
  check a login made with SAML; the service adds Flask, Flask-WTF,
  Authlib, joserfc, requests, gunicorn and markdown-it-py, and SAML adds
  pysaml2.  The confirmer needs what the verifier needs.  Versions are
  pinned in
  `pyproject.toml` and installed with pip's `--uploaded-prior-to`, so
  indirect dependencies are no newer than the release's date
  (`deploy/README.md`, Step 2).
- External programs: `git`, `ssh-keygen` (OpenSSH 8.1 or later), `openssl`
  (3.x), and `xmlsec1` for SAML (the service, the confirmer and the
  verifier).
- Forgejo 17 with Actions, and a Forgejo runner (13.3.0) for the
  confirmer, with the host executor: the workflow needs no container.
- Deployment: two systemd units and an nginx site (`deploy/`), and the
  confirmer's workflow (`deploy/confirm/`).
