# Validation Plan: qms-signer

| | |
|---|---|
| System | qms-signer `[version]`, with Forgejo `[version]` and `[login system]` |
| Document | Validation Plan `[number]`, revision `[n]` |
| System Owner | `[name]` |

## 1. System description and intended use

qms-signer records Part 11 electronic signatures on the controlled
documents of a quality management system kept in git and Forgejo.  A
signer reviews a pull request, logs in again at the moment of signing
(the institution login by OIDC or SAML, or the Forgejo password), and
qms-signer stores a signed, timestamped record of who signed what, in
which role and meaning, and how they logged in.  It writes the signers'
names and times into each document's Approvals table before the release
is merged, and checks every 15 minutes that each controlled document on
`main` carries valid signatures matching its table.  Anyone can check the
signatures with `qms-verify`, independently of the service.

Intended use: approval of controlled documents (QM-001, the SOPs, the work
instructions and `.qms/` configuration) under SOP-002, at `[institute]`.

## 2. Classification

- **GAMP category:** 5, custom software (SOP-004 Section 4.3).
- **GxP impact:** `[GxP-critical]`: it creates and holds electronic
  signatures under 21 CFR Part 11.  `[Reference the risk assessment]`.

## 3. Approach and lifecycle activities

All of SOP-004 Section 4.5.4's activities for Category 5 are performed,
scaled to a single small server:

| Activity | Document | Basis |
|---|---|---|
| User requirements | urs.md | Part 11, SOP-002, QM-001 Appendix A |
| Functional specification | fs.md | qms-signer's design |
| Design specification | ds.md | The design documentation, which SOP-004 Section 4.6.1 allows to serve as the DS |
| Installation qualification | iq.md | Run on the production server |
| Operational qualification | oq.md | qms-signer's automated tests, run against the installed version |
| Performance qualification | pq.md | A dry run with the real signers, the break-it tests, and the login-system test |
| Traceability | traceability.md | Each requirement to its tests |
| Validation report | validation-report.md | |

`[Note any activity added or left out, with the reason (SOP-004
Section 4.4.2).]`

## 4. Acceptance criteria

- Every IQ, OQ and PQ step passes, or its failure is documented,
  investigated, resolved and retested (SOP-004 Section 4.6.2).
- Every user requirement is covered by at least one passing test or a
  procedural control named in the traceability matrix.
- The login-system test shows that a forced login asks for the password
  and refuses another person's credentials, for each login method used.

## 5. Roles and responsibilities

| Role | Person | Responsibility |
|---|---|---|
| System Owner | `[name]` | This plan, the activities, the report |
| QA Representative | `[name]` | Approves this plan and the report |
| Software Lead (SOP-015) | `[name]` | The specifications and the OQ |
| Testers | `[names]` | IQ and PQ steps |
| Signers | `[names]` | The PQ dry run and login-system test |

## 6. Deliverables

The documents in this folder, completed and approved, with the evidence
each names (command output, the audit pack and archive from the dry run,
screenshots of the login-system test).

## 7. Timeline

`[dates]`

## Approval

| Role | Name | Signature | Date |
|---|---|---|---|
| System Owner | | | |
| QA Representative | | | |
