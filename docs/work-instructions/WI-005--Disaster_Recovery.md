---
title: "__NewInstitute__ Quality Manual"
subtitle: "WI-005: Disaster Recovery"
---

**Document Control**

- Document ID: WI-005
- Title: Disaster Recovery
- Revision: _(assigned on release)_
- Effective date: _(assigned on release)_

**Record of Revisions**

| Revision | Effective date | Author | Description of change | Retraining Required |
|----------|----------------|--------|-----------------------|---------------------|
|  |  |  | Initial release |  |

**Approvals**

| Role | Name | Signature / Date |
|------|------|------------------|
| Author |  |  |
| Approver |  |  |
| QA Representative |  |  |

## 1.0 PURPOSE

This Work Instruction (WI) describes how __NewInstitute__ continues its
work when qms-signer, or a system it depends on, is unavailable, and how
the electronic signature records are recovered after a failure. It is the
study continuity and disaster recovery plan, the recovery procedure and
the recovery test that
[SOP-004: Computer System Validation, Data Integrity and Data Management Procedure](SOP-004--Computer_System_Validation_Data_Integrity_and_Data_Management_Procedure.md)
Sections 4.8.4 and 4.8.5 require for qms-signer.

## 2.0 SCOPE

This WI covers:

- The loss of qms-signer's server or of its data (Section 5.4);
- The loss of qms-signer's signing key, with or without its custody copy
  (Sections 5.5 and 5.6);
- Re-establishing the starting point of trust when no signed change to
  the `.qms/` files is possible (Section 5.6);
- A suspected compromise of the signing key (Section 5.7);
- The loss of Forgejo or of the QMS repository (Section 5.8);
- The unavailability of a timestamping authority, the institution login
  or the mail relay (Section 5.9);
- The yearly recovery test (Section 5.10).

## 3.0 REFERENCES, TERMS AND ACRONYMS

### 3.1 Guidance and Regulatory References

- [21 CFR Part 11](https://www.ecfr.gov/current/title-21/chapter-I/subchapter-A/part-11):
  Electronic Records; Electronic Signatures
  - Section 11.10(c) (protection of records to enable their accurate and
    ready retrieval)
  - Section 11.70 (signature and record linking)

### 3.2 __NewInstitute__ References

1. [SOP-002: Document and Records Controls Procedure](SOP-002--Document_and_Records_Controls_Procedure.md)
2. [SOP-004: Computer System Validation, Data Integrity and Data Management Procedure](SOP-004--Computer_System_Validation_Data_Integrity_and_Data_Management_Procedure.md)
3. [SOP-010: Control of Nonconforming Observational Study Activities Procedure](SOP-010--Control_of_Nonconforming_Observational_Study_Activities_Procedure.md)
4. [WI-001: Signing and Releasing Controlled Documents](WI-001--Signing_and_Releasing_Controlled_Documents.md)
5. [WI-002: Managing Signers](WI-002--Managing_Signers.md)
6. [WI-003: Running and Validating the Signing Service](WI-003--Running_and_Validating_the_Signing_Service.md)
7. qms-signer installation guide (`deploy/README.md` in the release in
   use), section "Restoring from a backup"; a document of external origin
   per SOP-002 Section 4.7

### 3.3 Terms

- **Backup**: A dated folder made by qms-signer holding its database (with
  the audit log), the login evidence, a copy of each repository and its
  configuration. It does not hold the signing key or the secrets.

- **Custody copy**: The single protected copy of the signing key kept by
  the key custodians (WI-003 Section 5.5).

- **Recovery**: Bringing qms-signer, or a system it depends on, back to a
  state in which signing can resume under the criteria of Section 5.3.

### 3.4 Acronyms

- **QA**: Quality Assurance
- **QMS**: Quality Management System
- **SOP**: Standard Operating Procedure
- **TSA**: Timestamping Authority
- **WI**: Work Instruction

## 4.0 RESPONSIBILITIES

| Role | Responsibilities under this WI |
|------|--------------------------------|
| System Owner of qms-signer | Leads the technical recovery, records it as an incident, and conducts the yearly recovery test |
| QA Representative | Assesses the effect on records, decides when signing resumes, and handles any nonconformance |
| Key custodians | Restore or destroy the custody copy of the signing key, or of the confirmer's key, as this WI requires |
| Executive Management | Is informed of every recovery, approves interim measures (Section 5.2), and signs a new genesis record where Section 5.6 requires one |
| Forgejo administrator | Restores Forgejo and the QMS repository's settings; restores the confirmer and replaces its key (Sections 5.9 and 5.11) |
| Central IT | Restores the institution login |

## 5.0 PROCEDURE

### 5.1 Starting a Recovery

1. The person who discovers the failure tells the System Owner and the QA
   Representative.
2. The System Owner opens an incident record per SOP-004 Section 4.8.3,
   noting the time the failure began and what is affected.
3. If qms-signer's data may be damaged or tampered with, the System Owner
   stops both of its services and moves the damaged state aside rather
   than deleting it, so that it can be examined.
4. The QA Representative tells signers that signing is paused.

### 5.2 Continuity While Signing Is Unavailable

- **Maximum acceptable downtime:** `[5 working days]` for signing. Work
  continues meanwhile under the documents already released, which remain
  readable in Forgejo, or, if Forgejo is also down, in the latest archive
  (WI-004).
- **No controlled document is signed or released** while qms-signer is
  unavailable: approvals of controlled documents are recorded only in the
  electronic document management system (SOP-002 Section 4.4).
- **An urgent change that cannot wait** is decided by Executive
  Management and the QA Representative as an interim measure, recorded
  and handled per SOP-010, and the document is then released per WI-001
  as soon as signing resumes.
- If the downtime will exceed the maximum, the QA Representative informs
  Executive Management, and the Study Director of each study whose
  documents are waiting.

**Recovery priorities**, in order:

1. Preserve the evidence: the audit log, the repositories (which hold
   the signatures, the login evidence and the confirmations) and the
   damaged state.
2. Restore access to the released documents (Forgejo).
3. Restore qms-signer's records (the audit log).
4. Restore signing: the signing key, a TSA, the institution login and
   the confirmer.
5. Restore the checks: the check of `main`, the tag check, the anchors
   and the Forgejo settings check.

### 5.3 Criteria for Resuming Signing

The QA Representative allows signing to resume, and records the decision
in the incident record, when the System Owner has shown that:

- `qms-signer check-config` ends with `ok`;
- qms-signer's health page reports every check `ok`;
- `qms-signer audit-verify` has been run, and any problem it reports is
  explained in the incident record (Section 5.4);
- `qms-signer forgejo-audit` reports no problems;
- the signing key's fingerprint matches the key in `.qms/allowed_signers`
  and the key custody log;
- where the server, the signing key, the confirmer or its key was
  replaced, a test signing on the throw-away repository used for the
  performance qualification has succeeded, has counted (it is not left
  waiting for a confirmation), and has been checked with `qms-verify`.

### 5.4 qms-signer's Server or Data Lost or Damaged

1. If the server is lost, the System Owner builds a new one per the
   installation guide, Part 1, without creating a new signing key: the
   key custodians restore the custody copy (Section 5.5). Tokens and
   secrets lost with the server are made again and registered where they
   are used (the installation guide lists them).
2. The System Owner restores the latest good backup per the installation
   guide's section "Restoring from a backup", after checking the backup's
   manifest.
3. The System Owner runs `qms-signer audit-verify` and gives the output to
   the QA Representative.

What a restore loses, and what it does not:

- **Signatures are not lost.** Their tags are in Forgejo, and qms-signer
  rebuilds its copy of each repository from Forgejo.
- **Audit-log entries made after the backup are lost.** If an anchor was
  made after the backup, `audit-verify` reports that the entry it covers
  is missing or no longer matches. The QA Representative records in the
  incident record the period lost (from the backup to the failure) and
  each anchor reported, with this explanation. Until qms-signer can record
  a restore in its audit log, these reports recur at every later
  `audit-verify` and are answered by the incident record.
- **Login evidence is not lost.** The institution login's reply for each
  signing, and the confirmations of its keys, are in the repository with
  the signatures, and `qms-verify` checks them from there. qms-signer's
  own copies of the replies made after the backup are lost; nothing is
  checked from those copies.
- **Requests to the confirmer made after the backup are forgotten.** A
  signature left waiting for a confirmation at the time of the failure
  is found again at the worker's next check, and the confirmer is asked
  again.

### 5.5 Signing Key Lost, Custody Copy Available

1. The key custodians retrieve the custody copy and, with the System
   Owner, install it on the server.
2. The System Owner confirms that its fingerprint matches the key in
   `.qms/allowed_signers` and the key custody log, and runs
   `qms-signer check-config`.
3. The key custody log records the event.
4. If the key may have been exposed in the loss (for example a stolen
   server or disk), Section 5.7 also applies.

### 5.6 Re-establishing the Starting Point of Trust

A change to the `.qms/` files counts only if it is signed under the
versions in force just before it: by someone the registry recognises as
QA Representative for `qms-config`, with a signing key and a TSA that the
files then in force trust. When that is no longer possible, no change to
those files can take effect, and the starting point of trust has to be
re-established. This happens when:

- the signing key is lost and there is no custody copy;
- no one holding the QA Representative role for `qms-config` can sign
  (WI-002 Section 5.6), for example because the QA Representative's
  Forgejo account or institution-login identity changed and no other QA
  Representative is recognised (Section 5.8);
- no TSA trusted by `.qms/tsa-roots.pem` remains (Section 5.9);
- the confirmer's key is lost with no custody copy, and the institution
  login has since changed its signing key (Section 5.11);
- the institution login itself was replaced or renamed (a new issuer or
  entity ID) before the signing policy's `login_systems` was changed to
  name it, so that no login the policy recognises can be made.

1. The System Owner opens an incident record, and the QA Representative
   pauses signing.
2. The change needed is prepared on a branch:
   - for a lost key, the System Owner creates a new signing key (WI-003
     Section 5.1.3) and the key custodians make its custody copy; the QA
     Representative adds the new key's line to `.qms/allowed_signers` and
     sets `valid-before` on the lost key's line to the time it was lost,
     so that signatures made with it before then can still be checked;
   - for the registry, the QA Representative's new identity values, or a
     newly appointed QA Representative, in `.qms/signers.yaml`;
   - for the TSAs, the new TSA's certificates added to
     `.qms/tsa-roots.pem`, with the old ones kept;
   - for the confirmer, the new key's line added to
     `.qms/allowed_signers` (the Forgejo administrator creates the key),
     with the lost key's line kept;
   - for the institution login, its new entry under `login_systems` in
     `.qms/policy.yaml`, with the old one kept, and the signers' new
     identity values in `.qms/signers.yaml`.
3. The change cannot be signed, so the Forgejo administrator merges it
   with the branch protection lifted for that merge only, and the incident
   record says so. qms-signer's check of `main` reports the unsigned
   change until step 4 is complete.
4. Executive Management and the QA Representative sign a new genesis
   record (WI-003 Appendix A) for the commit that contains the change,
   stating the reason. The System Owner replaces the genesis pins in
   qms-signer's configuration, with any new key or TSA, and the QA
   Representative replaces their copy of the pins for the verifier. The
   Forgejo administrator replaces the pins in the confirmer's repository,
   from the new genesis record. The previous genesis record and pins are
   kept.
5. With the new pins, a signature counts only if the versions of the
   signer registry and signing policy it names are the ones in the new
   genesis record or later. qms-signer's check of `main` reports the
   documents whose signatures name earlier versions, and each is signed
   again (WI-001; a small change to each document is needed first, as in
   WI-001 Section 5.5). Documents and signatures from before can still be
   checked with the previous pins.
6. The QA Representative handles the event per SOP-010.

This is disruptive, which is why the custody copy of the key is checked
at every periodic review (WI-003 Section 5.5), a deputy QA Representative
is enrolled (WI-002 Section 5.6), new identities are added before old ones
are removed (WI-002 Section 5.3), two TSAs are configured (WI-003
Section 5.1.1), and central IT gives notice before changing the
institution login (WI-003 Section 5.1.2). qms-signer does not yet support
re-establishing trust in a way that keeps earlier signatures counting
under the new pins.

### 5.7 Suspected Compromise of the Signing Key

If the signing key may have been copied by someone else (for example a
breach of the server, or a lost or stolen custody copy):

1. The System Owner stops qms-signer and opens an incident record; the
   QA Representative pauses signing.
2. The System Owner and the QA Representative establish the earliest time
   at which the key may have been copied.
3. The System Owner compares the repository's `sig/` tags made since then
   with the audit log's `signature.created` entries (an audit pack for the
   period lists both, WI-004 Section 5.3). A tag with no matching entry
   was not made through qms-signer.
4. The System Owner restarts qms-signer, with signing still paused for
   everyone else, and the key is replaced as in WI-003 Section 5.5
   (planned rotation), with one difference: `valid-before` on the old
   key's line is set to the earliest time of step 2, not to the switch
   time. The change is signed with the old key, which is in force until
   the change is merged.
5. After the merge, signatures on documents made with the old key after
   that time no longer count, including genuine ones. qms-signer's check
   of `main` reports the documents affected, and each is signed again
   (WI-001, with a small change to each document first). Anchors made with
   the old key after that time fail at every later `audit-verify`; the QA
   Representative records them in the incident record.
6. Changes to the `.qms/` files are each judged with the key in force
   before them, so a change signed with the old key after that time still
   counts, including the change of step 4. The QA Representative reviews
   every such change with `qms-verify trust` and reverses, through a new
   signed change, any that is not genuine.
7. The QA Representative handles the event per SOP-010.

### 5.8 Forgejo or the QMS Repository Lost

1. The Forgejo administrator restores Forgejo from its own backup.
2. qms-signer keeps a copy of every signature tag it has made or seen.
   Tags missing from the restored Forgejo are pushed back by qms-signer
   within 15 minutes of it running again, and reported; this needs no
   action beyond recording it in the incident.
3. Releases merged after Forgejo's backup are undone, and no alert says
   so: the older `main` is still fully signed, and qms-signer's copy
   follows Forgejo's `main`. The QA Representative finds them from the
   audit log's `table.filled` entries, which name each pull request and
   the commit qms-signer filled, and from the signing receipts. That
   commit is usually still in qms-signer's copy of the repository; a
   branch pushed from it carries its signatures and filled tables, so a
   new pull request from it can be merged without signing again:

   ```
   git --git-dir /var/lib/qms-signer/mirror/<owner>/<name>.git push \
       <repository address> <commit>:refs/heads/<branch name>
   ```

   Otherwise the documents are signed and released again per WI-001.
4. Pull requests and discussion made after Forgejo's backup are lost; the
   QA Representative records them in the incident from the signature
   tags and the audit log, and any open pull request is opened again.
5. If the QMS repository itself cannot be restored, the System Owner and
   the Forgejo administrator create an empty repository of the same name
   in the same organization and push the controlled branch and every tag
   to it from qms-signer's copy (or from the latest backup or archive),
   before applying the protections:

   ```
   git --git-dir /var/lib/qms-signer/mirror/<owner>/<name>.git push \
       <repository address> 'refs/heads/*:refs/heads/*' \
       'refs/tags/*:refs/tags/*'
   ```

   They then apply the repository's settings, protections and webhook per
   the installation guide, Part 2, and run `qms-signer forgejo-audit`.
6. If Forgejo accounts were recreated, their account numbers change: each
   signer repeats WI-002 Section 5.2 step 4, and the QA Representative
   adds the new values to the signer registry (WI-002 Section 5.3). This
   needs a QA Representative whose account qms-signer still recognises; if
   none remains, Section 5.6 applies.

### 5.9 A TSA, the Institution Login or the Mail Relay Unavailable

- **A timestamping authority:** qms-signer tries each configured TSA in
  turn, so signing continues while one is available (WI-003 Section
  5.1.1). While none is, signing, anchors and archives wait. A TSA that
  is withdrawn permanently is replaced through a signed change to
  `.qms/tsa-roots.pem` and the configuration, which itself needs a working
  TSA already in force; if none remains, Section 5.6 applies.
- **The institution login:** signing waits for central IT to restore it.
  If the downtime would exceed the maximum, Executive Management and the
  QA Representative may decide to enable the Forgejo password method for
  the duration, as a change per WI-003 Section 5.8, recognizing that it
  provides no evidence from a third party.
- **The confirmer:** while the confirmer, its runner or its machine is
  down, signing continues for as long as the institution login keeps the
  signing key already confirmed, and nobody notices. A signature made
  with a key not yet confirmed, as after the institution login changes
  its keys, waits, and the QA Representative is alerted after about 20
  minutes. The Forgejo administrator restores the confirmer per the
  installation guide, and the System Owner then runs `qms-signer
  confirm-keys`. If the institution login has withdrawn the key in the
  meantime, the waiting signatures can never count: each document
  affected gets a new commit with a small change and is signed again
  (WI-001). The confirmer's machine holds no records, so nothing is
  restored from backup: its workflow and the genesis pins are in its
  repository in Forgejo, and its key is a secret there.
- **The mail relay:** emails are not delivered. Alerts about `main` and
  the signature tags are tried again at each check, and their audit-log
  entries are written once they are sent; receipts, lockout alerts and
  anchor emails are not sent again. Once mail is restored, the QA
  Representative reviews the audit log for the period (an audit pack by
  dates, WI-004) for events that would have raised an alert, and tells
  the people who signed during the outage that their receipts were not
  sent.

### 5.10 Yearly Recovery Test

At least once a year, and after any change to the backup arrangement, the
System Owner tests a restore without touching the production service
(SOP-004 Section 4.8.4):

1. Take the latest backup from the off-server copy, not from the
   qms-signer server.
2. Check its manifest (`sha256sum --check MANIFEST.sha256`) and that each
   repository bundle is complete (`git bundle verify`, inside a clone of
   the bundle).
3. Restore the database into a separate folder,
   with a copy of the configuration whose state folder points there, and
   run `qms-signer audit-verify` against it. The chain **SHALL** be intact.
   An anchor made after the backup is reported as covering an entry
   missing from the log; that is expected, and no other problem is.
4. Clone a restored repository bundle and run `qms-verify report main`
   on the clone with the QA Representative's copy of the genesis pins.
   The Result line **SHALL** read OK, which shows that the signatures,
   the login evidence and the confirmations were all restored.
5. Confirm that the custody copies of the signing key and of the
   confirmer's key are readable and match their lines in
   `.qms/allowed_signers` (WI-003 Section 5.5).
6. Record the test, its results and any corrective action, and give it to
   the QA Representative.

### 5.11 The Confirmer's Key Lost or Possibly Exposed

The confirmer's key signs the confirmations of the institution login's
keys. It cannot make a signature: someone holding it can record a false
login key, which is of use only together with the signing key.

**Lost, custody copy available.** The key custodian retrieves the custody
copy and the Forgejo administrator enters it again as the secret of the
confirmer's repository. Its fingerprint is compared with the confirmer's
line in `.qms/allowed_signers`, and the key custody log records the
event.

**Lost, no custody copy.** Confirmations already made stay valid, and
signing continues while the institution login keeps its current signing
key. The key is replaced as in WI-003 Section 5.5: the Forgejo
administrator creates a new key, and the QA Representative adds its line
to `.qms/allowed_signers` through a signed pull request. This **SHALL**
be done promptly: once the institution login changes its signing key, no
new signature counts until a confirmer's key is in force, including the
signature on that pull request, and Section 5.6 then applies.

**Possibly exposed** (for example a breach of the confirmer's machine or
of Forgejo's stored secrets, or a lost custody copy):

1. The Forgejo administrator disables the confirmer's workflow and opens
   an incident record with the System Owner; the QA Representative pauses
   signing.
2. The Forgejo administrator and the QA Representative establish the
   earliest time at which the key may have been copied.
3. The QA Representative lists the `loginkey/` tags in the QMS
   repository with their times (`git for-each-ref refs/tags/loginkey/`,
   and `git cat-file -p` on each), and asks central IT to state, for each
   key recorded since that time, whether the institution login published
   it. A key central IT does not recognise is reported to IT security,
   and the signatures whose login evidence it verifies are treated as
   suspected misuse (WI-002 Section 5.5).
4. The key is replaced as in WI-003 Section 5.5, with `valid-before` on
   the old key's line set to the earliest time of step 2. After the
   merge, confirmations made with the old key after that time no longer
   count, and neither do the signatures that depend on them.
5. For each genuine key among them, the Forgejo administrator removes
   the old `loginkey/` tag from Forgejo (lifting its protection for the
   moment), the System Owner removes the same tag from qms-signer's copy
   of the repository, and the Forgejo administrator starts the
   confirmer's workflow by hand for one login reply that the key signed.
   If the institution login still publishes the key, it is confirmed
   again and the signatures count again. If it does not, the documents
   concerned are signed again (WI-001, with a small change to each
   first).
6. The QA Representative runs the independent check (WI-003 Section 5.7)
   and handles the event per SOP-010.

## 6.0 TRAINING

The System Owner, the key custodians and the QA Representative **SHALL**
attest to this WI per SOP-016.

## 7.0 RECORDS

| Record | Location | Retention |
|--------|----------|-----------|
| Incident records of each recovery, with the decisions to resume signing | QMS files | Per SOP-002 Section 5.4 |
| New genesis records and the previous pins (Section 5.6) | QMS files | Per SOP-002 Section 5.4 |
| Key custody log entries | QMS files (WI-003 Appendix B) | Per SOP-002 Section 5.4 |
| Yearly recovery test records | QMS files | Per SOP-002 Section 5.4 |
| Related nonconformance records | Nonconformance Log | Per SOP-010 |
