---
title: "__NewInstitute__ Quality Manual"
subtitle: "WI-004: Supporting Audits and Inspections"
---

**Document Control**

- Document ID: WI-004
- Title: Supporting Audits and Inspections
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

This Work Instruction (WI) describes how __NewInstitute__ finds,
produces, explains and archives the electronic signature records of its
controlled documents for internal audits, for audits and inquiries by
data recipients, and for regulatory inspections relayed by them. It
supports
[SOP-002: Document and Records Controls Procedure](SOP-002--Document_and_Records_Controls_Procedure.md),
[SOP-007: Study Closeout and Archiving Procedure](SOP-007--Study_Closeout_and_Archiving_Procedure.md)
Section 5.5, and
[SOP-012: Internal and External Audit Procedure](SOP-012--Internal_and_External_Audit_Procedure.md).

## 2.0 SCOPE

This WI applies to the signature records produced by qms-signer, the
records supporting them (the login evidence, the confirmations of the
institution login's keys, and the audit log), and the copies and archives
made of them.

## 3.0 REFERENCES, TERMS AND ACRONYMS

### 3.1 Guidance and Regulatory References

- [21 CFR Part 11](https://www.ecfr.gov/current/title-21/chapter-I/subchapter-A/part-11):
  Electronic Records; Electronic Signatures
  - Section 11.10(b) (accurate and complete copies)
  - Section 11.10(c) (protection of records throughout retention)
  - Section 11.50 (signature manifestations)
  - Section 11.70 (signature and record linking)

- FDA Guidance for Industry, Part 11, Electronic Records; Electronic
  Signatures: Scope and Application (2003), Sections III.C.4 and III.C.5

### 3.2 __NewInstitute__ References

1. [QM-001: Quality Manual](QM-001--QualityManual.md), Appendix A
2. [SOP-002: Document and Records Controls Procedure](SOP-002--Document_and_Records_Controls_Procedure.md)
3. [SOP-007: Study Closeout and Archiving Procedure](SOP-007--Study_Closeout_and_Archiving_Procedure.md)
4. [SOP-012: Internal and External Audit Procedure](SOP-012--Internal_and_External_Audit_Procedure.md)
5. [WI-001: Signing and Releasing Controlled Documents](WI-001--Signing_and_Releasing_Controlled_Documents.md)
6. [WI-002: Managing Signers](WI-002--Managing_Signers.md)
7. [WI-003: Running and Validating the Signing Service](WI-003--Running_and_Validating_the_Signing_Service.md)

### 3.3 Terms

- **Archive**: A self-checking copy of one or more repositories, with the
  documents, every signature, the audit log, the login evidence and the
  means to check them, made by `qms-signer export` (Section 5.4).

- **Audit pack**: A folder made by `qms-signer audit-report` for a chosen
  set of signings, with their login evidence checked again and the
  audit-log entries concerned (Section 5.3).

- **Confirmation**: The record, made by the confirmer that the Forgejo
  administrator runs, that the institution login published a given
  signing key (WI-003). Login evidence is checked with confirmed keys.

- **Login evidence**: The institution login's own signed reply to each
  forced login, kept whole in the QMS repository with the record of
  exactly what the person asked to sign.

- **Signature report**: A report of every signature on the controlled
  documents at a given point, with every check and its result, made by
  `qms-verify report` (Section 5.2).

### 3.4 Acronyms

- **FDA**: U.S. Food and Drug Administration
- **QA**: Quality Assurance
- **QMS**: Quality Management System
- **SOP**: Standard Operating Procedure
- **WI**: Work Instruction

## 4.0 RESPONSIBILITIES

| Role | Responsibilities under this WI |
|------|--------------------------------|
| QA Representative | Produces signature reports, decides what is shared, makes and certifies archives, and explains the records to auditors |
| Management Representative | Coordinates requests from data recipients and their auditors, and the provision of certified copies (QM-001 Appendix A.2; SOP-007 Section 5.5.1) |
| System Owner of qms-signer | Runs the commands that need qms-signer's server: the audit pack and the archive |

## 5.0 PROCEDURE

### 5.1 Where the Records Are

| What | Where | Seen in Forgejo's web pages |
|------|-------|-----------------------------|
| The released document, with each signer's name, the meaning and the date and time in its Approvals table | QMS repository, `main` | Yes |
| The signatures (`sig/` tags) and their timestamps (`ts/` tags) | QMS repository | No: read with the tools below |
| The login evidence (`ev/` tags) and the confirmations of the institution login's keys (`loginkey/` tags) | QMS repository | No: read with the tools below |
| The audit-log anchors (`audit/` tags) | QMS repository | No |
| The signer registry and signing policy | QMS repository, `.qms/` | Yes |
| The review discussion | Forgejo pull requests | Yes |
| The audit log | qms-signer's server | No |

Each signature names the exact content it applies to, which is the link
between signature and record that 21 CFR 11.70 requires; the Approvals
table shows the name, date and time, and meaning, as 11.50 requires.

A full clone of the repository carries the signatures. A download of a
branch as a ZIP file does not.

### 5.2 Signature Report

The signature report needs only a clone of the repository and the genesis
pins, so the QA Representative can make it anywhere, including in front
of an auditor:

```
qms-verify --repo <clone> --pins <pins file> report main
```

- After `report`, `--doc SOP-002` limits it to one document, `--history`
  adds the signatures on earlier revisions, and `-o FILE` writes it to a
  file. Before `report`, `--json` gives the same for programs.
- For each document it shows the ID, title, revision and path; for each
  signature the role, printed name, meaning, statement, the time given by
  the TSA, how the signer logged in, and the tags; and every check with
  its result, including the check of the login: that the institution
  login's own reply, signed with a confirmed key, names this person and
  this signing. A failed check is shown as a failure, never left out.
- Where signers log in with SAML, the computer that runs `qms-verify`
  also needs the `xmlsec1` program and the pysaml2 library, as the
  qms-signer installation has.
- Its Result line reads OK only if every document is completely and
  validly signed.

### 5.3 Audit Pack

The audit pack needs qms-signer's audit log, so the System Owner makes
it on qms-signer's server, at the QA Representative's
request:

```
qms-signer audit-report --doc SOP-002 -o <folder>
```

- The selection is made with `--doc`, `--pr`, `--person` (a registry ID),
  `--since` and `--until`, and `--repo` where qms-signer looks after
  several repositories.
- The folder holds `audit-pack.md`, with each signature in scope and its
  login evidence checked again, the state of the whole audit log (its
  chain and its anchors) and the audit-log extract; the same extract as
  `audit-log.csv`; and a signature report for each document in scope.
- Other people's failed logins are left out unless they fall within the
  selection, because they are personal data.

### 5.4 Archive

An archive is made by the System Owner on qms-signer's server, with the
QA Representative:

- after the first release of the QMS;
- at the close-out of each study whose documents are kept in a repository
  of their own, with `--repo` naming that repository (SOP-007 Section
  5.2);
- before qms-signer is retired (WI-003 Section 5.10);
- on request.

```
qms-signer export <folder> [--repo <owner/name>]
```

The archive holds, for each repository, the whole repository in one git
bundle, the documents as plain text, the signature reports, and the pins,
service key and TSA certificates the checks start from; the whole audit
log and its status; the verifier, runnable with plain Python, with the
package files it needs to check SAML logins where SAML is used; and a
manifest of every file, timestamped by the TSA. The login evidence and
the confirmations are inside the repository bundle. Its
`README.md` describes it and `VERIFY.md` explains how to check the
signatures, including by hand with standard tools.

The archive is stored per SOP-007 Section 5.3 and retained per SOP-002
Section 5.4. It contains personal data, so access to it is restricted
like access to qms-signer's server.

### 5.5 Certified Copies

An archive, or a part of it, becomes a certified copy (SOP-002 Section
3.3; SOP-007 Section 5.5.1) when the QA Representative:

1. Runs the checks in the archive's `README.md` (every file unchanged, the
   manifest's timestamp valid) and the verifier per its `VERIFY.md`, with
   the Result line reading OK;
2. Compares the pins in the archive with the genesis record;
3. Signs and dates the certification statement (Appendix A).

Copies that are not certified **SHALL** be marked "not a certified copy"
(SOP-007 Section 5.5.2). Every provision of a copy and every access to the
archive is recorded in the retrieval and access log (SOP-007 Section
5.5).

FDA recommends providing "reasonable and useful access to records during
an inspection", and that "the copying process used produces copies that
preserve the content and meaning of the record" (Scope and Application
guidance, Section III.C.4). The archive's documents are plain text, from
which other formats can be produced on request.

### 5.6 Answering an Auditor's Questions

| The auditor asks | The QA Representative shows |
|------------------|-----------------------------|
| "Show me the approved document and who approved it." | The document on `main` in Forgejo, or a copy of it: names, meanings and times in its Approvals table |
| "How do I know this is genuine?" | The signature report, made on the spot (Section 5.2): each signature checked against the service's key, the timestamp and the document's content, the signer's eligibility on that date, and the Approvals table |
| "What changed, and who reviewed it?" | The pull request in Forgejo: the changes, the discussion, and qms-signer's comments as a timeline. Earlier revisions are in the repository's history |
| "Prove the signer entered their credentials when they signed." | The audit pack (Section 5.3): the audit-log entries for that signing and the institution login's signed reply, checked again. The validation records (WI-003, login-system test) show that a forced login asks for the password |
| "Was the signer qualified and authorized on that date?" | The signer registry as it stood at signing (each signature names the version used), the enrolment record, and the Qualification and Training Records it refers to (WI-002) |
| "What happens when someone guesses passwords?" | The lockout entries in the audit log, the alert emails and their incident records, and WI-003 Section 5.2 |
| "Is the system validated and controlled?" | The validation package, the Forgejo settings reports, the key custody log, the QMS documents and these WIs, and the certification to FDA (WI-003) |
| "Give me a copy to take away." | An archive, or the parts of it in scope, certified per Section 5.5 |

What the login evidence shows: who logged in, and that the login was made
for that particular signing, in the institution login's own signed
words, checked with a key that the confirmer, not the signing service,
recorded. The administrator of the signing service therefore cannot have
made it up alone. That the login was fresh, with the password
entered, is shown by the validation of the institution login, not by the
evidence itself. With the Forgejo password method there is no evidence
from a third party.

### 5.7 Internal Audits

Internal audits of document control (SOP-012) **SHOULD** include, by
sample:

- Signature reports for documents released in the period, with the Result
  line OK;
- Registry entries against their enrolment records, Qualification Records
  and Training Records (WI-002);
- Alerts and their incident records (WI-003 Section 5.2);
- The QA Representative's monthly checks and the anchor emails (WI-003
  Sections 5.3 and 5.7).

The QA Representative's own activities under WI-002 and WI-003 are
audited by someone independent of them (QM-001 Appendix A.3).

### 5.8 Requests from Data Recipients

The Management Representative coordinates requests from data recipients
and their auditors (QM-001 Appendix A.2). The QA Representative decides,
with the Management Representative, which records are in scope, and
shares no more personal data than the request needs: signature reports
and certified archives of the repositories concerned in most cases, and
audit packs only for the signings in question.

## 6.0 TRAINING

The QA Representative, the Management Representative and the System Owner
of qms-signer **SHALL** attest to this WI per SOP-016.

## 7.0 RECORDS

| Record | Location | Retention |
|--------|----------|-----------|
| Archives | Archive storage per SOP-007 Section 5.3 | Per SOP-002 Section 5.4 |
| Certification statements (Appendix A) | With the archive, and in the QMS files | Per SOP-002 Section 5.4 |
| Retrieval and access log | Per SOP-007 Section 5.5 | Per SOP-002 Section 5.4 |
| Audit packs and signature reports provided | With the audit or request records | Per SOP-002 Section 5.4 |

## APPENDIX A: CERTIFICATION STATEMENT TEMPLATE

| Field | Entry |
|-------|-------|
| Archive folder name (`qms-archive-<date>-<time>`) | |
| Repositories it holds | |
| Made by and on | |
| File check (`README.md`): result | |
| Manifest timestamp: time and result | |
| Verifier (`VERIFY.md`): Result line | |
| Pins compared with the genesis record: result | |
| Statement | I certify that this archive is an exact, complete and unaltered copy of the electronic records it holds, as they stood when it was made. |
| QA Representative: name, signature and date | |
