---
title: "__NewInstitute__ Quality Manual"
subtitle: "WI-001: Signing and Releasing Controlled Documents"
---

**Document Control**

- Document ID: WI-001
- Title: Signing and Releasing Controlled Documents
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

This Work Instruction (WI) describes, step by step, how a controlled
document is prepared, reviewed, signed and released at __NewInstitute__
using Forgejo, which holds the controlled documents, and qms-signer, which
records the electronic signatures. It implements the review, approval and
release requirements of
[SOP-002: Document and Records Controls Procedure](SOP-002--Document_and_Records_Controls_Procedure.md)
Sections 4.3 to 4.6 for documents kept in the QMS repository.

## 2.0 SCOPE

This WI applies to every controlled document kept in a repository that
qms-signer looks after, and to everyone who writes, approves, signs or
releases one: Authors, Approvers and the QA Representative.

Changes to the signer registry and the signing policy are signed the same
way; what is particular to them is in
[WI-002: Managing Signers](WI-002--Managing_Signers.md).

This WI does **NOT** apply to records (SOP-002 Section 5.0), which are not
signed through qms-signer.

## 3.0 REFERENCES, TERMS AND ACRONYMS

### 3.1 Guidance and Regulatory References

- [21 CFR Part 11](https://www.ecfr.gov/current/title-21/chapter-I/subchapter-A/part-11):
  Electronic Records; Electronic Signatures
  - Section 11.10(j) (accountability for actions under an electronic
    signature)
  - Section 11.50 (signature manifestations)
  - Section 11.200(a) (electronic signature components and controls)

### 3.2 __NewInstitute__ References

1. [QM-001: Quality Manual](QM-001--QualityManual.md)
2. [SOP-002: Document and Records Controls Procedure](SOP-002--Document_and_Records_Controls_Procedure.md)
3. [SOP-016: Training and Competency Management Procedure](SOP-016--Training_and_Competency_Management_Procedure.md)
4. [WI-002: Managing Signers](WI-002--Managing_Signers.md)
5. [WI-003: Running and Validating the Signing Service](WI-003--Running_and_Validating_the_Signing_Service.md)

### 3.3 Terms

- **Approvals table**: The table at the top of each controlled document
  with one row per required signature. qms-signer fills in the Name and
  Signature/Date cells once every row is signed.

- **Branch**: A named line of changes in the repository. Each revision is
  prepared on a branch of its own and released by merging it into `main`.

- **Pull request**: A request in Forgejo to merge a branch into `main`.
  It shows the changes, holds the review discussion and links to the
  signing page.

- **QMS repository**: The Forgejo repository holding __NewInstitute__'s
  controlled documents. Its branch `main` holds the released revision of
  every document.

- **qms-signer**: The validated signing service that makes each signer
  log in again at the moment of signing and records each signature.

- **Receipt**: The confirmation qms-signer shows and emails to a signer,
  with a copy to QA, after each signing.

- **Signing page**: qms-signer's page for a pull request, which shows each
  document as it will be signed and the rows the person may sign.

### 3.4 Acronyms

- **QA**: Quality Assurance
- **QMS**: Quality Management System
- **SOP**: Standard Operating Procedure
- **WI**: Work Instruction

## 4.0 RESPONSIBILITIES

| Role | Responsibilities under this WI |
|------|--------------------------------|
| Author | Prepares the revision on a branch, completes the Document Control list and the Record of Revisions, and signs the Author row (Sections 5.2, 5.4) |
| Approver | Reviews the revision, determines and records whether retraining is required (SOP-002 Section 4.5), and signs an Approver row (Sections 5.3, 5.4) |
| QA Representative | Reviews the revision for compliance with SOP-002, signs the QA Representative row, and releases the document by merging (Sections 5.3 to 5.6) |
| Every signer | Keeps their credentials to themselves, locks their screen when away, and reports any receipt they did not expect (Section 5.7) |

## 5.0 PROCEDURE

### 5.1 Before You Start

Before taking part, each person **SHALL**:

- Have a personal Forgejo account and an institution login. Accounts
  **SHALL NOT** be shared.
- Be enrolled as a signer, with the roles and kinds of document they may
  sign, per WI-002, if they will sign.
- Have attested to this WI and to SOP-002 per SOP-016.

A new document needs a document identifier from the QA Representative
before it is created (SOP-002 Section 4.2).

### 5.2 Preparing a Revision

1. In Forgejo, open the QMS repository and the document to change, and
   click the pencil icon (*Edit file*). For a new document, use *Add
   file*, *New file*, and start from the QA Representative's document
   template.
2. Make the change. Use the *Preview* tab to see how the document will
   look.
3. At the top of the document:
   - in the Document Control list, set the Revision to the next revision
     and the Effective date to the planned effective date. qms-signer
     refuses to sign while either still reads `_(assigned on release)_`.
     If the release slips past that date, the document is changed and
     signed again;
   - add a row to the Record of Revisions with the Revision, Effective
     date, Author and a concise Description of change (SOP-002 Section
     4.3). The Retraining Required entry is the Approver's determination
     (Section 5.3);
   - leave the Approvals table's rows as they are: one row per required
     role. Add a row for each further Approver needed. Do not remove a
     row: qms-signer adds back any role the policy requires, and the
     document can then never be complete. The Name and Signature/Date
     cells, whether blank or still showing the previous revision's
     signatures, are not part of what is signed; qms-signer rewrites them
     at release (Section 5.6).
4. Anything the document depends on **SHALL** be embedded in it (such as
   an image in the repository) or be a controlled document itself.
   Signatures cover the document and its embedded images, not the content
   of links.
5. Under the editor, choose *Create a new branch for this commit and
   start a pull request*, give the branch a meaningful name (for example
   `sop-002-rev-5`), and commit. Forgejo then opens the pull request
   form; give it a title and description and create it.
6. For further changes, open the pull request's *Files changed* tab and
   choose *Edit file* on the document. This commits to the same branch.
   Starting again from the repository page would create a second branch
   and pull request.

Pull requests **SHALL** come from branches of the QMS repository, not from
forks: qms-signer writes the names into the Approvals table on the pull
request's branch and cannot write to a fork. Unrelated documents
**SHOULD** be changed in separate pull requests, so that one document
waiting for a signature does not hold up another.

Within a few minutes, qms-signer posts a comment on the pull request with
a line per controlled document, a column per role and a *Sign* link for
each row still to be signed. It sets the status `qms/signatures`: pending
while signatures are missing, failed if something is wrong (the comment
says what).

### 5.3 Review

1. Reviewers comment on the pull request; the Author makes the changes
   on the same branch (Section 5.2, step 6).
2. The Approver determines whether the revision requires retraining,
   applying SOP-016 Section 4.6, and records the determination as "Yes"
   or "No" in the Retraining Required column (SOP-002 Section 4.5), by
   editing the document on the pull request's branch (Section 5.2,
   step 6) before anyone signs.
3. All changes **SHALL** be finished before anyone signs. Any change to
   a document after it has been signed, other than in the Approvals
   table's Name and Signature/Date cells, means every row of that
   document must be signed again. Documents in the same pull request that
   were not changed keep their signatures.

### 5.4 Signing

Each signer, for their own rows:

1. Click a *Sign* link in qms-signer's comment on the pull request. If
   asked, log in with Forgejo.
2. Read each document on the signing page. It is shown exactly as it will
   be signed, with the Name and Signature/Date cells blank. *Source text*
   shows the raw text. If the page reports invisible characters, they are
   marked in the text; query them with the Author before signing.
3. Tick the rows to sign. Each shows its role and the meaning of the
   signature. Click *Sign the ticked rows*.
4. The page *You are about to sign* lists the ticked rows and their
   meanings. Choose a login button and log in again. The institution
   login asks for the password, and second factor where required, even if
   you are already logged in. This fresh login is your electronic
   signature, and is legally binding in the same way as your handwritten
   signature.
5. qms-signer records the signatures and shows a receipt, which it also
   emails to you with a copy to QA.

If the signing page refuses the signing because the pull request has
changed since it was loaded, read the documents again and sign again.

Occasionally the signing page and the receipt say that your signature is
*waiting*. This happens the first time anyone signs, and whenever the
institution login has changed its own signing key: your signature counts
once that key has been confirmed, normally within a few minutes, and you
do not need to do anything. Do not sign again. If it is still waiting
after half an hour, tell the QA Representative.

By default, five failed logins within 15 minutes lock signing for 30
minutes, and QA and IT security are told. A login with someone else's
credentials is a failure and is reported at once.

### 5.5 A Signature in the Wrong Row

A signature cannot be withdrawn. If someone signs a row by mistake (the
wrong role, or the wrong document), before the pull request is merged:

1. The Author makes a small change to that document (an added blank line
   is enough) and notes the reason in the pull request.
2. Every row of that document is signed again.

The mistaken signature stays in the history, on a version that was never
released.

### 5.6 Release

1. When every row of every controlled document in the pull request is
   signed, qms-signer adds one commit to the branch that writes each
   signer's legal name, the meaning of the signature and the time into
   the Approvals tables. The status `qms/signatures` then turns to
   success.
2. The QA Representative merges the pull request with *Create merge
   commit* and *Delete branch* ticked. Only the QA Representative releases
   controlled documents (SOP-002 Section 4.1); the merge is the release.
   If Forgejo answers "Please try again later" just after qms-signer's
   commit, wait a few seconds and merge again.
3. The QA Representative communicates the release to the personnel
   concerned (SOP-002 Section 4.6) and, where retraining is required,
   tells the Management Representative, who arranges fresh attestations
   per SOP-016 Sections 4.4 and 4.6.

The released document is the file on `main`, which shows each signer's
name, the date and time of signing and the meaning of the signature, as
21 CFR 11.50 requires. Word or PDF copies made from it are uncontrolled
copies and **SHALL** be marked as such. Earlier revisions remain in the
repository's history and are not on `main`, so they are removed from use
(SOP-002 Section 4.8).

A pull request that is closed without merging can have its branch
deleted; any signatures made on it remain as a record of a version that
was never released.

### 5.7 Accountability and Care of Credentials

Each person is accountable and responsible for what is signed under their
electronic signature (21 CFR 11.10(j)). Each signer **SHALL**:

- Never let anyone else use their accounts, passwords or second factor,
  and never sign on someone else's behalf;
- Lock their screen whenever they leave their computer: anyone at an
  unlocked computer with a saved password could sign in their name;
- Report to the QA Representative and IT security at once any receipt
  for a signing they did not make, and any lockout they did not cause.

Falsifying a signature or record is a serious breach of this QMS and is
handled as a nonconformance.

### 5.8 Checks After Release

The merge button is not the control. Every 15 minutes qms-signer checks
that each controlled document on `main` is fully signed and that its
Approvals table matches its signatures, and alerts the QA Representative
otherwise. These checks, and the QA Representative's response to them per
WI-003, are what ensure that only approved documents are released.

## 6.0 TRAINING

Authors, Approvers and the QA Representative **SHALL** attest to this WI
per SOP-016 before taking part in the activities it describes.

## 7.0 RECORDS

The following records are created by the activities in this WI and
retained per SOP-002 Section 5.4:

| Record | Location |
|--------|----------|
| The released document, with its Record of Revisions and filled Approvals table | QMS repository, `main` |
| Signatures and their timestamps (git tags) | QMS repository |
| Review discussion and the changes reviewed | Forgejo pull request |
| Signing receipts | Email of the signer and of QA |
| Login evidence for each signing | QMS repository (git tags) |
| Audit log of logins and signings | qms-signer server (WI-003) |
