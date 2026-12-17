---
title: "__NewInstitute__ Quality Manual"
subtitle: "WI-003: Running and Validating the Signing Service"
---

**Document Control**

- Document ID: WI-003
- Title: Running and Validating the Signing Service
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

This Work Instruction (WI) describes how __NewInstitute__ sets up, runs,
monitors, changes and validates qms-signer, the service that records
electronic signatures on controlled documents. It implements, for
qms-signer, the computer system validation and operation requirements of
[SOP-004: Computer System Validation, Data Integrity and Data Management Procedure](SOP-004--Computer_System_Validation_Data_Integrity_and_Data_Management_Procedure.md)
Sections 4.4 to 4.9, and the agreements with service providers required
by
[SOP-006: Outsourced Activities Procedure](SOP-006--Outsourced_Activities_Procedure.md)
Section 4.3.

The commands themselves are in the installation guide of the qms-signer
release in use (`deploy/README.md`); this WI says who does what, when, and
what is recorded.

## 2.0 SCOPE

This WI applies to the qms-signer installation, the server it runs on,
and the settings of Forgejo and of the institution login on which its
controls depend, from first installation to retirement.

Restoring the service after a failure is described in
[WI-005: Disaster Recovery](WI-005--Disaster_Recovery.md).

## 3.0 REFERENCES, TERMS AND ACRONYMS

### 3.1 Guidance and Regulatory References

- [21 CFR Part 11](https://www.ecfr.gov/current/title-21/chapter-I/subchapter-A/part-11):
  Electronic Records; Electronic Signatures
  - Section 11.10(a) (validation)
  - Section 11.10(e) (audit trails)
  - Section 11.100(c) (certification to FDA)
  - Section 11.300(d) (detection and reporting of unauthorized use)

- [GAMP 5](https://guidance-docs.ispe.org/doi/book/10.1002/9781946964571):
  A Risk-Based Approach to Compliant GxP Computerized Systems

### 3.2 __NewInstitute__ References

1. [QM-001: Quality Manual](QM-001--QualityManual.md), Appendix A
2. [SOP-002: Document and Records Controls Procedure](SOP-002--Document_and_Records_Controls_Procedure.md)
3. [SOP-004: Computer System Validation, Data Integrity and Data Management Procedure](SOP-004--Computer_System_Validation_Data_Integrity_and_Data_Management_Procedure.md)
4. [SOP-006: Outsourced Activities Procedure](SOP-006--Outsourced_Activities_Procedure.md)
5. [SOP-010: Control of Nonconforming Observational Study Activities Procedure](SOP-010--Control_of_Nonconforming_Observational_Study_Activities_Procedure.md)
6. [WI-001: Signing and Releasing Controlled Documents](WI-001--Signing_and_Releasing_Controlled_Documents.md)
7. [WI-002: Managing Signers](WI-002--Managing_Signers.md)
8. [WI-004: Supporting Audits and Inspections](WI-004--Supporting_Audits_and_Inspections.md)
9. [WI-005: Disaster Recovery](WI-005--Disaster_Recovery.md)
10. qms-signer documentation for the release in use, documents of external
    origin per SOP-002 Section 4.7: the installation guide
    (`deploy/README.md`), the validation package (`docs/validation/`),
    including the Design Specification (`ds.md`), and the login-system
    requirements (`docs/login-system-requirements.md`)

### 3.3 Terms

- **Anchor**: A copy of the audit log's latest fingerprint, timestamped
  by the TSA, stored in the QMS repository as an `audit/<date>` tag and
  emailed to QA, against which the audit log is later checked.

- **Audit log**: qms-signer's record of every login, signing, alert and
  housekeeping event, in which each entry carries a fingerprint of the
  one before.

- **Confirmation**: The confirmer's signed and timestamped record, kept
  in the QMS repository as a `loginkey/` tag, that the institution login
  published a given signing key and that the key verifies a login reply.
  A signature made with the institution login counts only once the key
  behind its login evidence has a confirmation.

- **Confirmer**: A small program of the qms-signer release, run by the
  Forgejo administrator on a machine and with a key that the
  administrator of the qms-signer server does not control. It fetches
  the institution login's published signing keys and records the
  confirmations.

- **Genesis record**: The signed record by which Executive Management and
  the QA Representative approve the first version of the four `.qms/`
  files of a repository, by their fingerprints (Appendix A).

- **Genesis pins**: The fingerprints listed in the genesis record, entered
  in qms-signer's configuration and in the QA Representative's copy for
  the verifier. Every later version of the `.qms/` files is trusted only
  through a chain of signed changes from them.

- **Key custodian**: A person who holds the custody copy of the signing
  key, or of the confirmer's key, and is responsible for its safekeeping.

- **Login evidence**: The institution login's own signed reply to a
  forced login, kept whole in the QMS repository as an `ev/` tag,
  together with the record of exactly what the person asked to sign.

- **Signing key**: qms-signer's private key, with which it signs every
  signature record. Its public half is in `.qms/allowed_signers`.

- **TSA**: Timestamping authority, the independent provider whose
  timestamps establish when each signature was made.

### 3.4 Acronyms

- **FDA**: U.S. Food and Drug Administration
- **IQ**: Installation Qualification
- **IT**: Information Technology
- **OQ**: Operational Qualification
- **PQ**: Performance Qualification
- **QA**: Quality Assurance
- **QMS**: Quality Management System
- **SOP**: Standard Operating Procedure
- **TSA**: Timestamping Authority
- **WI**: Work Instruction

## 4.0 RESPONSIBILITIES

| Role | Responsibilities under this WI |
|------|--------------------------------|
| Executive Management | Appoints the System Owner of qms-signer and the key custodians; signs the genesis record with the QA Representative; signs the certification to FDA (Section 5.1.8) |
| System Owner of qms-signer | Installs, runs and changes qms-signer and its server; handles alerts with the QA Representative; keeps the backups and the custody arrangements working; conducts the periodic review (SOP-004 Section 4.2) |
| QA Representative | Agrees the settings in Section 5.1.1; signs the genesis record; approves the validation and every change; reads and acts on alerts; runs the monthly independent check (Section 5.7) |
| Key custodians | Hold the custody copy of the signing key (Section 5.5). By default the System Owner and one other person named by Executive Management. The custody copy of the confirmer's key is held by the Forgejo administrator or a custodian who is not the System Owner |
| Forgejo administrator | Applies and maintains the Forgejo settings in Section 5.4; installs and runs the confirmer, and keeps its key (Section 5.5) |
| Central IT (internal or external provider) | Runs the institution login to the requirements agreed in Section 5.1.2 |

Where possible, the administrators of Forgejo, of the qms-signer server
and of the institution login, and the key custodians, **SHOULD** be
different people, so that no one person can both change records and
defeat the checks on them.

In particular, the administrator of the qms-signer server and the
Forgejo administrator **SHOULD** be different people. The first holds
the signing key and the second the confirmer's key. One person holding
both can create a signature in another person's name alone; held
separately, that takes the two acting together (21 CFR 11.200(a)(3)).
Where one person holds both roles, the validation plan's risk assessment
**SHALL** record it as an accepted risk, since no check in qms-signer
then stands between that person and a signature in another's name.

## 5.0 PROCEDURE

### 5.1 First Setup

The steps below are in the order they are carried out. The validation of
Section 5.1.7 is done under a stand-alone validation plan, because SOP-004
is released together with the rest of the QMS, after the validation.

#### 5.1.1 Settings Agreed Before Installation

The System Owner and the QA Representative agree, and record in the
validation plan:

| Setting | Default | Consideration |
|---------|---------|---------------|
| Login methods | Institution login (OIDC or SAML) | The Forgejo password method has no evidence from a third party and is used only if the institution login is not available |
| Timestamping authorities | Two | Signing stops while no TSA can be reached. Configure two from the start, with both TSAs' certificates in `.qms/tsa-roots.pem` |
| Audit-log anchor | At most daily, only after new activity | A longer interval leaves more recent entries open to undetected rewriting by someone with access to the server |
| Forgejo settings check | Weekly, with a read-only token | Without the token on the server, it is run by hand quarterly and after every change |
| Backups | Daily, 14 kept, copied off the server | Each backup holds the audit log and login evidence; the signing key is not in them |
| Confirmer | Asked at once, then 2 and 10 minutes later; QA alerted 10 minutes after the last request | The first signature with a key of the institution login not yet confirmed waits until its confirmation, normally a few minutes. As delivered |
| Alert recipients | QA and IT security | Addresses in the configuration's `[notify]` section |
| Lockout | 5 failures in 15 minutes lock signing for 30 minutes | As delivered |

#### 5.1.2 Agreements

Before first use, the System Owner arranges written agreements with the
providers below: per SOP-006 Section 4.3 for an external organization,
and, for a provider within __NewInstitute__ (such as its own central IT),
a written arrangement covering the same points:

- **Central IT, for the institution login.** The agreement **SHALL**
  cover the requirements in the qms-signer login-system requirements,
  including that a forced login always asks for the password, that
  repeated wrong passwords lock the account and are reported to IT
  security, and that QA is given notice before any change to the
  authentication settings. It **SHALL** also cover the two requirements
  that concern the login evidence: that the login system's published
  signing keys can be fetched by the confirmer and stay published for at
  least 30 minutes after last use, and which attributes about a person
  the login system releases to qms-signer (Section 5.1.7). For SAML,
  central IT can register qms-signer by importing its metadata from
  `https://[qms-signer address]/auth/saml/metadata`.
- **Each TSA provider**, for the timestamping service and notice of
  changes to its certificates.
- **Any provider hosting the server or Forgejo.**

#### 5.1.3 Installation

1. The System Owner installs qms-signer on a server of its own, following
   Part 1 of the installation guide of the validated release.
2. During installation the System Owner creates the signing key, records
   its fingerprint, makes the custody copy (Section 5.5), and gives the
   QA Representative the line for `.qms/allowed_signers`.
3. The Forgejo administrator installs the confirmer, following the
   section on the confirmer in the installation guide: its account and
   private repository in Forgejo, its workflow and runner, and its key.
   The Forgejo administrator records the key's fingerprint, makes its
   custody copy (Section 5.5), and gives the QA Representative the
   confirmer's line for `.qms/allowed_signers`. The System Owner takes no
   part in this step and is given no access to the confirmer's machine,
   repository or key.
4. qms-signer then runs with no repository configured: signers can enrol,
   and nothing can be signed.

#### 5.1.4 Enrolment, the Documents and the `.qms/` Files

1. Signers obtain their identity values and have their identity verified
   per WI-002 Section 5.2, steps 1 to 4.
2. The QA Representative converts each controlled document's Document
   Control table to the four-item list qms-signer reads (`- Document ID:`,
   `- Title:`, `- Revision:`, `- Effective date:`), as these WIs already
   have.
3. The QA Representative prepares the four `.qms/` files of the QMS
   repository through ordinary pull requests: the signing policy, with a
   kind for each type of controlled document (including `WI-*.md` for
   these WIs) and, under `login_systems`, the institution login exactly
   as central IT registered qms-signer with it (the System Owner
   provides the values); the signer registry, granting roles for each
   kind and the QA Representative's role for `qms-config` too;
   `allowed_signers` with the two lines from Section 5.1.3, the signing
   key's and the confirmer's; and `tsa-roots.pem` with the TSAs'
   certificates. Nothing is signed yet, and nothing is in effect.

#### 5.1.5 Genesis Record

1. The QA Representative merges the `.qms/` files to `main` and notes the
   commit.
2. The System Owner or the QA Representative prints the genesis pins for
   that commit with `qms-verify trust --init` on a clone of the
   repository (installation guide, Part 2).
3. Executive Management and the QA Representative review the four files
   and sign the genesis record (Appendix A). A handwritten signature, or
   a signed PDF, is acceptable for this record (SOP-002 Section 3.3).
4. The System Owner enters the pins in qms-signer's configuration, and
   the QA Representative keeps a copy of them for the verifier (Section
   5.7). Both are checked against the genesis record.
5. The Forgejo administrator enters the pins in the confirmer's
   repository, copying them from the signed genesis record itself and
   not from the System Owner, and the QA Representative checks them
   against the record.

From then on, any change to the `.qms/` files needs the QA
Representative's signature (WI-002).

#### 5.1.6 Adding the Repository

The System Owner and the Forgejo administrator follow Part 2 of the
installation guide: access for qms-signer's accounts and the confirmer's,
the repository's protections, merge styles and webhook, the
configuration, and the Forgejo settings check, until it reports no
problems.

#### 5.1.7 Validation Before First Use

The System Owner and the QA Representative validate qms-signer per the
qms-signer validation package (`docs/validation/`): the validation plan,
approved by the System Owner and the QA Representative; the
installation, operational and performance qualifications, including the
login-system test (PQ-03) from a signer's usual computer; and the
validation report.

The login evidence is permanent: the institution login's reply to each
signing login is stored whole in the QMS repository, readable by everyone
who can read the repository and included in every archive, and it cannot
be shortened afterwards without the signatures made at that login ceasing
to count. As part of PQ-03, and before the first real signature, the QA
Representative and central IT therefore **SHALL** read what the
institution login actually sends, decide whether each item about a person
is acceptable in a permanent record (considering applicable privacy law),
and, where it is not, have central IT reduce what is released to
qms-signer and repeat the test. The outcome is recorded in the validation
report.

#### 5.1.8 Certification to FDA

Before the first real electronic signature, Executive Management sends
FDA the certification required by 21 CFR 11.100(c), that the electronic
signatures in __NewInstitute__'s system are intended to be the legally
binding equivalent of handwritten signatures, in the form and to the
address that section specifies. One certification covers the whole
organization. A copy is kept.

#### 5.1.9 First Release

1. The QMS documents, including these WIs, are released together in one
   pull request per WI-001.
2. The QA Representative writes the initial release record, stating that
   qms-signer was validated before first use under the stand-alone plan,
   that the validation meets SOP-004 now in effect, and that the genesis
   record is the starting point of trust.
3. The System Owner and the QA Representative make the first archive
   (WI-004 Section 5.4).

### 5.2 Responding to Alerts

qms-signer emails the alerts below. The QA Representative reads them and
acts with the System Owner. Each alert is handled the same working day,
and each event that may affect the integrity of records is documented as
an incident per SOP-004 Section 4.8.3 and, where it is a nonconformance,
per SOP-010.

| Email subject begins | Meaning | Action |
|----------------------|---------|--------|
| `qms-signer: signing locked for` | Repeated failed logins at signing | Contact the person. If they did not cause it, treat it as possible misuse (WI-002 Section 5.5). `qms-signer unlock` ends a lockout early when QA decides it is safe |
| `qms-signer: wrong person at a signing login for` | Someone logged in as another person at a signing | Investigate at once with the people concerned and IT security, as possible misuse (WI-002 Section 5.5) |
| `qms-signer: problems found in` | Unsigned content or a mismatched Approvals table on `main`, or a signature tag missing or changed in Forgejo | For content: open a pull request restoring the last released content, which still carries its signatures, and merge it; find out how the content reached `main`. For tags: qms-signer has already pushed a missing tag back; find out who removed it and check the Forgejo settings (Section 5.4) |
| `qms-signer: problems fixed in` | The problems reported earlier are gone | Record the outcome in the incident |
| `qms-signer: a new signature does not verify` | A signature just made failed qms-signer's own check | Pause signing; the System Owner checks the configuration and the signing key against `.qms/allowed_signers` |
| `qms-signer: a signing's outcome is not known` | Forgejo did not confirm whether a signing's tags arrived | Check the pull request's qms-signer comment and status; tell the signer whether to sign again |
| `qms-signer: the login system's signing key was confirmed` | The first signing with the institution login: its key was recorded by the confirmer | None; keep the email |
| `qms-signer: the login system's signing key changed and was confirmed` | The institution login has a new signing key, and the confirmer recorded it | None if central IT changes keys routinely; keep the email. If the change is unexpected, ask central IT whether they made it |
| `qms-signer: a login could NOT be confirmed` | A signature is waiting because the key behind its login evidence was not confirmed within about 20 minutes | Ask the Forgejo administrator to look at the confirmer's workflow runs. If the confirmer or its runner was not working, the administrator restores it and the System Owner runs `qms-signer confirm-keys`. If a run reports that the reply does not verify with any published key, treat it as possible misuse (WI-002 Section 5.5) and involve central IT and IT security: the signature does not count, and the document is signed again after a new commit |
| `qms-signer: audit log anchored` | An anchor was made | Keep the email (Section 5.3) |
| `qms-signer: Forgejo settings check:` | The weekly settings report | Review it; have the Forgejo administrator correct any problem; keep the report |
| `qms-signer: Forgejo settings check could not run` | The weekly check failed | The System Owner restores it and runs the check by hand |
| `qms-signer: backup failed` | A backup was not made | The System Owner corrects the cause and makes a backup by hand |

Signing receipts need no action unless the signer did not expect them
(WI-001 Section 5.7).

### 5.3 Audit Log and Anchors

- The QA Representative keeps every anchor email for the retention period:
  each is a copy of the audit log's state held outside the server.
- Once a month, the System Owner runs `qms-signer audit-verify` and gives
  the output to the QA Representative, who confirms that the chain is
  intact, that it matches every anchor, and that an anchor followed each
  period of signing activity.
- A problem reported by `audit-verify` is an incident (Section 5.2).
- An anchor that cannot be made, for example while no TSA can be reached,
  is not emailed; qms-signer logs it and tries again at each check. The
  monthly check is how a missing anchor is noticed.

### 5.4 Forgejo Settings

The settings qms-signer depends on are listed in the qms-signer Design
Specification, Section 12: the repository's tag and branch protection,
the webhook, `qms-bot`'s access, the merge styles and the related Forgejo
server settings; and, for the confirmer, the protection of its
`loginkey/` tags, Actions switched off in the QMS repository, and
`qms-bot` able to start the confirmer's workflow but not to read or
change the confirmer's repository.

- The Forgejo administrator applies them when a repository is added
  (Section 5.1.6) and **SHALL NOT** change them without change control
  (Section 5.8).
- The weekly settings report is reviewed by the QA Representative.
- Quarterly and after any change to Forgejo, the System Owner and the
  Forgejo administrator check the items the report lists as to be checked
  by hand, and record the result.
- When a repository is added to qms-signer, it is also added to the team
  of the account used by the settings check.

### 5.5 Signing Key Custody and Rotation

**Custody.** The signing key exists on the qms-signer server and in one
custody copy, which **SHALL** be:

- made at installation, before the key is first used;
- encrypted, and stored offline in a locked place, by a key custodian
  other than the server's administrator where possible: `[custody method
  and location]`;
- checked at each periodic review: the copy is readable and its
  fingerprint matches the key in `.qms/allowed_signers`;
- recorded in the key custody log (Appendix B) whenever it is made,
  checked, moved or destroyed.

The backups deliberately exclude the key. Without the custody copy, a
lost key cannot be replaced without re-establishing the trust root
(WI-005 Section 5.6).

**Planned rotation.** The key is replaced when a key custodian leaves, at
`[interval, for example every five years]`, or when Executive Management
decides:

1. The System Owner creates the new key on the server (installation
   guide, Step 3, with a new file name) and records its fingerprint.
2. The QA Representative changes `.qms/allowed_signers` through a signed
   pull request: the new key's line with `valid-after` set to the planned
   switch time, and `valid-before` with the same time added to the old
   key's line. The change is signed with the old key, which is still in
   force.
3. At the switch time, the System Owner sets the new key in qms-signer's
   configuration (`[signing] key_file`), runs `qms-signer check-config`
   and restarts the services. No signing takes place during the switch.
4. The next signing is checked with `qms-verify` (Section 5.7) to confirm
   the new key is in use and accepted.
5. The key custodians make the custody copy of the new key, and destroy
   the old private key and its custody copy. The old public key stays in
   `.qms/allowed_signers`, so earlier signatures can still be checked.

A key that is lost or may have been exposed is handled per WI-005.

**The confirmer's key.** The confirmer's key exists as a secret of the
confirmer's repository in Forgejo and in one custody copy. The custody
rules above apply to it, with these differences:

- its custody copy is held by the Forgejo administrator or another key
  custodian who is not the administrator of the qms-signer server, and
  is stored apart from the custody copy of the signing key: `[custody
  method and location]`;
- the System Owner **SHALL NOT** be given the key, its custody copy, or
  access to the confirmer's repository, runner or machine;
- at each periodic review, its fingerprint is compared with the
  confirmer's line in `.qms/allowed_signers`.

It is rotated on the same occasions as the signing key, and when the
Forgejo administrator changes. The Forgejo administrator creates the new
key; the QA Representative changes `.qms/allowed_signers` through a
signed pull request, adding the new line (`qms-login-confirmer`, with
`valid-after`) and `valid-before` to the old line; at the switch time the
Forgejo administrator replaces the secret in the confirmer's repository.
The old public key stays in the file, so earlier confirmations can still
be checked. Confirmations already made are not made again.

### 5.6 Backups

- qms-signer backs up its own state daily (Section 5.1.1). The
  institution's backup system copies the backup folder off the server:
  `[backup system and location]`.
- The System Owner confirms weekly that recent backups exist and that no
  backup failure was reported.
- A restore is tested at least once a year, and after any change to the
  backup arrangement, per WI-005 Section 5.10, and the test is recorded
  (SOP-004 Section 4.8.4).

### 5.7 QA's Independent Monthly Check

Once a month, the QA Representative checks the signatures without relying
on qms-signer or its server:

1. Clone the QMS repository from Forgejo.
2. Run the verifier with the QA Representative's own copy of the genesis
   pins: `qms-verify --repo <clone> --pins <pins file> report main`. The
   report's Result line **SHALL** read OK.
3. Run `qms-verify --repo <clone> --pins <pins file> trust` and confirm
   that every change to the `.qms/` files is believed.
4. File the report.

A failed check is an incident (Section 5.2).

### 5.8 Changes

Every change to qms-signer, its configuration, its server, the Forgejo
settings of Section 5.4, the institution login's authentication settings
or the TSAs **SHALL** be handled per SOP-004 Section 4.8.1:

1. The System Owner describes the change and assesses its impact on the
   validated state.
2. The System Owner and the QA Representative approve it before release.
3. Retesting proportionate to the change is done and recorded, for
   example: the operational qualification for a new qms-signer release;
   the login-system test (PQ-03) after any change to the institution
   login; the Forgejo settings check after any change to Forgejo; a test
   signing after a change of TSA.
4. A new qms-signer release is installed per the installation guide's
   section on upgrading, and its documentation replaces the previous
   release's in document control.

Central IT's notice of changes to the institution login (Section 5.1.2)
starts this process.

### 5.9 Periodic Review

At least once a year (SOP-004 Section 4.8.2), the System Owner reviews,
with the QA Representative:

- The changes, incidents and alerts since the last review;
- The monthly `audit-verify` results and QA's monthly checks;
- The Forgejo settings reports and the checks by hand;
- The periodic review of signers (WI-002 Section 5.7);
- The latest restore test (Section 5.6);
- A repeat of the login-system test (PQ-03 of the validation package);
- The custody copies of the signing key and of the confirmer's key
  (Section 5.5), and that the two are still held by different people;
- The confirmation emails since the last review, against central IT's
  account of when the institution login changed its signing keys;
- Whether what the institution login releases to qms-signer has changed
  (Section 5.1.7);
- The validity of the TSAs' certificates and of the agreements in
  Section 5.1.2;
- Whether qms-signer's intended use or classification has changed.

The review is documented and its corrective actions tracked to
completion.

### 5.10 Retirement

When qms-signer is retired (SOP-004 Section 4.9), the System Owner and
the QA Representative make a final archive of every repository (WI-004),
which carries the audit log, the login evidence and the confirmations,
and confirm that it checks out. The
genesis records, the pins and the public keys are kept with it for the
retention period.

## 6.0 TRAINING

The System Owner, the key custodians and the QA Representative **SHALL**
attest to this WI per SOP-016 before performing the activities it
describes.

## 7.0 RECORDS

| Record | Location | Retention |
|--------|----------|-----------|
| Validation plan, qualifications and report | QMS files | Per SOP-002 Section 5.4 |
| Genesis record (Appendix A) | QMS files | Per SOP-002 Section 5.4 |
| Certification to FDA (copy) | QMS files | Per SOP-002 Section 5.4 |
| Initial release record | QMS files | Per SOP-002 Section 5.4 |
| Agreements with central IT, TSAs and hosts | Per SOP-006 Section 4.3.3, or QMS files for internal arrangements | Per SOP-006 |
| Incident records arising from alerts | QMS files | Per SOP-002 Section 5.4 |
| Anchor emails, settings reports, `audit-verify` outputs, QA's monthly reports | QMS files | Per SOP-002 Section 5.4 |
| Key custody log (Appendix B) | QMS files | Per SOP-002 Section 5.4 |
| Change records and periodic reviews | QMS files | Per SOP-002 Section 5.4 |

## APPENDIX A: GENESIS RECORD TEMPLATE

| Field | Entry |
|-------|-------|
| Repository | `[owner/name]` on `[Forgejo address]` |
| Genesis commit | |
| `.qms/policy.yaml` blob ID | |
| `.qms/signers.yaml` blob ID | |
| `.qms/allowed_signers` blob ID | |
| `.qms/tsa-roots.pem` blob ID | |
| qms-signer's signing key fingerprint (from `allowed_signers`) | |
| The confirmer's key fingerprint (from `allowed_signers`), as reported by the Forgejo administrator | |
| Institution login named in the policy's `login_systems` (issuer or entity ID) | |
| Statement | We have reviewed the four files identified above and approve them as the first trusted version of the signing policy, the signer registry, the keys of the signing service and of the confirmer, and the trusted timestamping authorities for this repository. |
| Executive Management: name, signature and date | |
| QA Representative: name, signature and date | |

## APPENDIX B: KEY CUSTODY LOG TEMPLATE

| Date | Key fingerprint | Event (made, checked, moved, destroyed) | Location | Custodian | Witness |
|------|-----------------|------------------------------------------|----------|-----------|---------|
|  |  |  |  |  |  |
