# Work instruction templates

Five work instructions that say how an institute using the obs-qms SOPs
does its document control with Forgejo and qms-signer.  The SOPs say what
must be done and name no tool; these say how, with this system.  They
are kept here, with the software they describe, so that obs-qms stays
tool-neutral and the instructions change in the same release as the
software.

| Document | For | Under |
|---|---|---|
| [WI-001](WI-001--Signing_and_Releasing_Controlled_Documents.md) Signing and Releasing Controlled Documents | Authors, Approvers, QA | SOP-002 |
| [WI-002](WI-002--Managing_Signers.md) Managing Signers | QA | SOP-002, SOP-004, SOP-016 |
| [WI-003](WI-003--Running_and_Validating_the_Signing_Service.md) Running and Validating the Signing Service | System Owner, QA, key custodians | SOP-004, SOP-006 |
| [WI-004](WI-004--Supporting_Audits_and_Inspections.md) Supporting Audits and Inspections | QA, Management Representative | SOP-002, SOP-007, SOP-012 |
| [WI-005](WI-005--Disaster_Recovery.md) Disaster Recovery | System Owner, QA, key custodians | SOP-004 |

## Using them

When the institute adapts its documents (before anyone signs):

1. Copy the five files into the QMS repository, next to the SOPs.
2. Replace `__NewInstitute__`, and fill in each `[bracketed]` choice,
   such as the backup system or the custody arrangements for the signing
   key.  Change the identifiers if QA numbers work instructions
   differently (SOP-002 Section 4.2).
3. Check the section references to the SOPs if the institute's SOPs
   differ from obs-qms.
4. Convert the Document Control *table* of QM-001 and each SOP to the
   four-item list these WIs use (`- Document ID:`, `- Title:`,
   `- Revision:`, `- Effective date:`).  qms-signer reads only the list,
   so it cannot sign the obs-qms documents as they stand.
5. In the signing policy, list `WI-*.md` as a kind of controlled
   document (for example `wi`), and in the signer registry grant the
   Author, Approver and QA Representative roles for that kind.
6. Release them with the SOPs in the first release (WI-001).

They already have the Document Control list and the Approvals table that
qms-signer reads, and the Record of Revisions that SOP-002 requires, so
they can be signed as they stand.  They refer to the qms-signer
documentation of the release in use (`deploy/README.md`,
`docs/validation/`, `docs/login-system-requirements.md`), which the
institute controls as documents of external origin.

## Known gaps

Two procedures in WI-005 work around things qms-signer does not yet do:

- **Re-establishing trust when no signed change to the `.qms/` files is
  possible** (WI-005 Section 5.6): after the signing key is lost without
  a custody copy, when no QA Representative the registry recognises can
  sign, or when every trusted TSA is withdrawn.  It needs a new genesis
  record, and signatures that name earlier versions of the signer
  registry or policy then no longer count under the new pins, so those
  documents are signed again.  A way to re-establish trust that keeps
  earlier signatures counting would need a change to qms-signer.
- **Recording a restore in the audit log** (WI-005 Section 5.4).  After a
  restore from backup, any anchor made after the backup is reported by
  every later `qms-signer audit-verify`, and is explained by the incident
  record rather than by the log itself.
