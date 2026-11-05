---
title: "__NewInstitute__ Quality Manual"
subtitle: "WI-002: Managing Signers"
---

**Document Control**

- Document ID: WI-002
- Title: Managing Signers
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

This Work Instruction (WI) describes how __NewInstitute__ decides who may
sign controlled documents electronically, in which roles and for which
kinds of document, and how it records that decision in the signer
registry used by qms-signer. It covers enrolment, changes, departures,
misuse and periodic review.

It implements, for electronic signatures, the selection of approvers in
[SOP-002: Document and Records Controls Procedure](SOP-002--Document_and_Records_Controls_Procedure.md)
Section 4.4, the user management of
[SOP-004: Computer System Validation, Data Integrity and Data Management Procedure](SOP-004--Computer_System_Validation_Data_Integrity_and_Data_Management_Procedure.md)
Section 4.7.4, and the qualification and training records of
[SOP-016: Training and Competency Management Procedure](SOP-016--Training_and_Competency_Management_Procedure.md).

## 2.0 SCOPE

This WI applies to every person who signs, or is to sign, controlled
documents through qms-signer, and to the QA Representative, who maintains
the signer registry.

## 3.0 REFERENCES, TERMS AND ACRONYMS

### 3.1 Guidance and Regulatory References

- [21 CFR Part 11](https://www.ecfr.gov/current/title-21/chapter-I/subchapter-A/part-11):
  Electronic Records; Electronic Signatures
  - Section 11.100(a) (an electronic signature is unique to one individual
    and not reused or reassigned)
  - Section 11.100(b) (identity verified before an electronic signature
    is assigned)
  - Section 11.300 (controls for identification codes and passwords)

### 3.2 __NewInstitute__ References

1. [QM-001: Quality Manual](QM-001--QualityManual.md), Appendix A
2. [SOP-002: Document and Records Controls Procedure](SOP-002--Document_and_Records_Controls_Procedure.md)
3. [SOP-004: Computer System Validation, Data Integrity and Data Management Procedure](SOP-004--Computer_System_Validation_Data_Integrity_and_Data_Management_Procedure.md)
4. [SOP-010: Control of Nonconforming Observational Study Activities Procedure](SOP-010--Control_of_Nonconforming_Observational_Study_Activities_Procedure.md)
5. [SOP-016: Training and Competency Management Procedure](SOP-016--Training_and_Competency_Management_Procedure.md)
6. [WI-001: Signing and Releasing Controlled Documents](WI-001--Signing_and_Releasing_Controlled_Documents.md)
7. [WI-003: Running and Validating the Signing Service](WI-003--Running_and_Validating_the_Signing_Service.md)
8. [WI-005: Disaster Recovery](WI-005--Disaster_Recovery.md)
9. qms-signer Design Specification (`docs/validation/ds.md` in the
   release in use), Section 4.2, which gives the registry's format; a
   document of external origin per SOP-002 Section 4.7

### 3.3 Terms

- **Enrolment record**: The record of an individual's identity
  verification and of the roles granted to them (Appendix A).

- **Institution login**: __NewInstitute__'s central login system, which
  qms-signer uses to make a signer log in again at the moment of signing.

- **Signer registry**: The file `.qms/signers.yaml` in the QMS repository,
  listing each person who may sign, their legal name, how qms-signer
  recognises their logins, the roles they may sign in for each kind of
  document, and the dates between which they may sign.

- **Signing policy**: The file `.qms/policy.yaml` in the QMS repository,
  defining the kinds of controlled document, the roles and their
  meanings, the roles every document of a kind needs, and the separation
  of duties.

### 3.4 Acronyms

- **ID**: Identification
- **QA**: Quality Assurance
- **QMS**: Quality Management System
- **SOP**: Standard Operating Procedure
- **WI**: Work Instruction

## 4.0 RESPONSIBILITIES

| Role | Responsibilities under this WI |
|------|--------------------------------|
| QA Representative | Verifies identity, grants roles, maintains and signs the signer registry, revokes signing rights, and conducts the periodic review |
| Management Representative | Maintains the Qualification and Training Records the registry refers to (SOP-016) |
| Executive Management | Appoints the QA Representative (QM-001 Appendix A.2), whose enrolment follows Section 5.6 |
| Individual | Proves their identity, obtains their identity values from qms-signer, and keeps their accounts and credentials to themselves |
| System Owner of qms-signer | Asks the Forgejo administrator and central IT to create and deactivate accounts as this WI requires (WI-003) |

## 5.0 PROCEDURE

### 5.1 Principles

- Each person **SHALL** have one entry in the signer registry, with a
  registry ID that is never reused or given to anyone else, even after
  they leave.
- Each of a person's identities (their Forgejo account number and their
  institution-login identity) **SHALL** belong to that person alone.
  Usernames and email addresses are not used to recognise anyone.
- A person may sign a row only if the registry grants them that role for
  that kind of document, on the date of signing.
- qms-signer reads the registry from `main` only. Every change to it is a
  pull request signed by the QA Representative (WI-001), and takes effect
  when merged.
- Granting a role for a kind of document is how approvers are selected
  (SOP-002 Section 4.4): the decision is made once, when the role is
  granted, on the basis of the person's credentials.

### 5.2 Enrolling a Signer

1. **Accounts.** The individual obtains a personal Forgejo account and an
   institution-login account (WI-003). Shared accounts **SHALL NOT** be
   enrolled.
2. **Identity.** The QA Representative verifies the individual's identity
   before enrolling them (21 CFR 11.100(b)), in person, against an
   official photo identity document such as a passport or a
   government-issued identity card. The legal name in the registry is the
   name on that document. The enrolment record notes the type of document
   seen, not its number.
3. **Qualification and training.** The QA Representative confirms that a
   Qualification Record exists for the individual and that it supports
   each role to be granted for each kind of document, and that the
   individual has attested to WI-001 and SOP-002 (SOP-016 Sections 4.3 to
   4.5).
4. **Identity values.** The individual opens qms-signer's enrolment page
   (`https://[qms-signer address]/enroll`), logs in with Forgejo, clicks
   *Show my institution login identity* and logs in again. The page shows
   their Forgejo account number, their institution-login identity and a
   draft registry entry. The individual sends the page's values to the
   QA Representative. Values copied from elsewhere, such as an
   administrator's view of the login system, **SHALL NOT** be used: they
   can differ from what qms-signer receives.
5. **Registry change.** The QA Representative edits `.qms/signers.yaml`
   on a new branch (WI-001 Section 5.2), adding the entry:
   - `id`: a new registry ID, for example `p-` and the person's name;
   - `legal_name` and `email`;
   - `forge` and `identities`: the values from the enrolment page;
   - `roles`: each role with the kinds of document it covers, for example
     `{role: Approver, kinds: [qm, sop, wi]}`. A QA Representative's role
     **SHALL** include the kind `qms-config`, which covers the signer
     registry and signing policy themselves;
   - `training_ref` and `credentials_ref`: references to the person's
     Training Record and Qualification Record;
   - `valid_from`: the date from which they may sign, and `valid_until`
     if their signing rights are for a fixed period.
6. **Signature.** The QA Representative signs the change through
   qms-signer as QA Representative and merges it (WI-001 Sections 5.4 to
   5.6). The person may sign from the moment it is merged.
7. **Record.** The QA Representative completes and signs the enrolment
   record (Appendix A), with a link to the merged pull request.

At first setup, before the genesis record, nothing can be signed: the
first version of the registry, with everyone enrolled in steps 1 to 4, is
approved by the genesis record instead of steps 5 and 6 (WI-003 Section
5.1.5).

If the Forgejo password method is enabled at __NewInstitute__, the
individual also sets up an authenticator app in Forgejo (*Settings*,
*Security*, *Two-factor authentication (TOTP)*) before signing that way.

### 5.3 Changing a Signer's Entry

Each change is a registry change signed by the QA Representative, as in
Section 5.2 steps 5 and 6:

- **A new role or kind of document:** confirm the Qualification Record
  supports it, then add it to `roles`.
- **A change of legal name:** confirm the new name against an official
  document and change `legal_name`. Documents signed earlier keep the
  name in force when they were signed.
- **A new institution-login identity or Forgejo account** (for example
  after central IT changes the login system): the individual repeats
  Section 5.2 step 4, and the new values are added next to the old ones,
  before the old ones stop working. qms-signer recognises a person only
  by an identity listed in the registry, so a QA Representative whose old
  identity stopped working first could not sign the change that adds the
  new one. The old values are removed by a later change.

Two registry or policy changes prepared at the same time **SHALL** be
merged one after the other, because each change counts only if it was
signed under the versions in force just before it. Once the first is
merged, the second's branch is updated from `main`, the file is changed
slightly (a comment line starting with `#` is enough) and it is signed
again. The pull request's status can show success before this is done,
so it does not prove that the change will count; `qms-verify trust`
after the merge does (WI-003 Section 5.7).

### 5.4 When a Signer Leaves or Changes Role

1. The QA Representative sets `valid_until` to the date the signing
   rights end, or removes the roles concerned, through a signed registry
   change. Documents the person signed earlier stay valid.
2. The System Owner of qms-signer asks the Forgejo administrator and
   central IT to deactivate or adjust the person's accounts (SOP-004
   Section 4.7.4).
3. The entry is kept, with its registry ID, so that earlier signatures
   can always be traced to the person.

### 5.5 Misused Credentials

If a person's credentials have been, or may have been, used by someone
else:

1. The QA Representative adds an entry to the registry's `revoked` list
   with the person's registry ID, `since` (the earliest time the misuse
   may have begun), `until` if it is known to have ended, and the reason,
   through a signed registry change. Every signature by that person in
   that period then counts as invalid, even on documents already
   released.
2. The person's accounts are secured with central IT and the Forgejo
   administrator (new password, new second factor).
3. The QA Representative handles the event as a nonconformance per
   SOP-010 and an incident per SOP-004 Section 4.8.3, identifies the
   documents affected (qms-signer's check of `main` reports them), and
   has them signed again (WI-001).

### 5.6 Succession of the QA Representative

By default only the QA Representative signs registry and policy changes,
and a change counts only if it was signed by someone holding that role
for the kind `qms-config` in the registry before it. Before a QA
Representative leaves:

1. Executive Management appoints the successor.
2. The outgoing QA Representative enrols the successor (Section 5.2) and
   signs that change.
3. The successor then signs the change that ends the outgoing QA
   Representative's signing rights (Section 5.4).

If no one holding the QA Representative role for `qms-config` can sign,
no registry or policy change can take effect, and the starting point of
trust has to be re-established (WI-005 Section 5.6). To avoid this,
Executive Management **SHOULD** appoint a deputy QA Representative (QM-001
Appendix A.2), enrolled in advance with that role for `qms-config`.

### 5.7 Periodic Review

At least once a year, as part of the periodic review of qms-signer
(SOP-004 Section 4.8.2), the QA Representative reviews:

- Each registry entry against the current staff list and role
  assignments, including `valid_until` for anyone who has left;
- The roles and kinds granted, against the Qualification Records;
- Who holds write access and merge rights in the QMS repository, with the
  Forgejo administrator;
- That the accounts of people who have left are deactivated, with central
  IT.

Findings are recorded and corrected through registry changes as above.

## 6.0 TRAINING

The QA Representative **SHALL** attest to this WI per SOP-016 before
maintaining the signer registry. Signers are trained through WI-001.

## 7.0 RECORDS

| Record | Location | Retention |
|--------|----------|-----------|
| Signer registry and its history | QMS repository, `.qms/signers.yaml` | Per SOP-002 Section 5.4 |
| Enrolment records (Appendix A) | QMS files | Per SOP-002 Section 5.4 |
| Periodic review of signers | QMS files, with the periodic review of qms-signer | Per SOP-002 Section 5.4 |
| Revocations and their nonconformance records | QMS repository and the Nonconformance Log | Per SOP-002 Section 5.4 |

## APPENDIX A: ENROLMENT RECORD TEMPLATE

| Field | Entry |
|-------|-------|
| Legal name (as on the identity document) | |
| Registry ID | |
| Identity document type seen (not its number) | |
| Identity verified by (name) and date | |
| Forgejo username and account number | |
| Institution-login identity (issuer and subject, or attribute value) | |
| Roles granted, each with its kinds of document | |
| Qualification Record reference, confirmed to support the roles | |
| Training Record reference, with attestations to WI-001 and SOP-002 | |
| Signing rights from (and until, if fixed) | |
| Registry change pull request | |
| Statement by the individual: "I understand that my electronic signature in qms-signer is the legally binding equivalent of my handwritten signature." Signature and date | |
| QA Representative signature and date | |
