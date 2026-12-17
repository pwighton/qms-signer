# User Requirements Specification: qms-signer

What qms-signer must do, from the user's point of view, written so each
requirement can be tested or verified (SOP-004 Section 4.6.1).  Part 11
references are to 21 CFR Part 11; "procedure" means the requirement is met
by a work instruction rather than by the software.  `[Add any local
requirements at the end.]`

## A. Electronic signatures

| ID | Requirement | Source | Verified by |
|---|---|---|---|
| URS-01 | Each electronic signature belongs to one person and is never reused by or reassigned to anyone else. | 11.100(a) | OQ, procedure (WI-002) |
| URS-02 | A person's identity is verified before they are enrolled as a signer. | 11.100(b) | Procedure (WI-002) |
| URS-03 | Every signing requires the signer to enter all of their signature components (identification and password, and a second factor where required) at the moment of signing, even when already logged in. | 11.200(a)(1) | OQ, PQ-03 |
| URS-04 | Using someone else's signature requires the collaboration of two or more people: a person logged in as one signer cannot sign with another person's login. | 11.200(a)(2), (a)(3) | OQ, PQ-03 |
| URS-05 | Each signed document shows, in its human-readable form, the printed name of each signer, the date and time of signing, and the meaning of the signature. | 11.50 | OQ, PQ-01 |
| URS-06 | Each signature is linked to the exact content signed, so it cannot be removed, copied or moved to falsify another record. | 11.70 | OQ, PQ-02 |
| URS-07 | Repeated failed logins lock signing for a time and are reported at once to QA and IT security; a login by the wrong person is reported at once. | 11.300(d) | OQ, PQ-02, PQ-03 |
| URS-25 | For signatures made with the institution login, no one administrator can create a signature in another person's name alone: each signature is backed by the login system's own signed reply, kept with the signature and checked against login-system keys recorded by a party other than whoever runs the signing service. | 11.200(a)(3), 11.10(d) | OQ, IQ-13 to IQ-15, PQ-01 |
| URS-08 | Passwords, second factors and accounts meet the institution's controls for uniqueness, renewal and loss. | 11.300(a) to (c), (e) | Procedure (login-system agreement, WI-003) |

## B. Records and the audit trail

| ID | Requirement | Source | Verified by |
|---|---|---|---|
| URS-09 | A secure, computer-generated, time-stamped audit trail records logins, signings and anomalies; changing or deleting an entry is detectable, including by whoever runs the server. | 11.10(e) | OQ, PQ-01 |
| URS-10 | Accurate and complete copies of the signed documents and their signature records can be produced in human-readable and electronic form, for inspection and to take away. | 11.10(b) | OQ, PQ-01 |
| URS-11 | Signed documents, signatures and their evidence stay retrievable and checkable for the retention period, without depending on the signing service. | 11.10(c), SOP-002 Section 5.4 | OQ, PQ-01 |
| URS-12 | Only authorized people can use the signing service, and only to see what they may already see in Forgejo. | 11.10(d) | OQ |
| URS-13 | The signing steps happen only in order: choose what to sign, see it, log in again, sign; nothing is signed if the content or the signer's eligibility changed in between. | 11.10(f) | OQ |
| URS-14 | Only a person holding the role required for a row, for that kind of document, can sign it, within the dates they are authorized. | 11.10(g) | OQ |
| URS-15 | People who use or run the system are trained for it. | 11.10(i) | Procedure (WI-001 to WI-003, SOP-016) |
| URS-16 | Signers are held accountable for what is signed under their electronic signature. | 11.10(j) | Procedure (WI-001) |
| URS-17 | The system's documentation is controlled. | 11.10(k) | Procedure (SOP-002) |

## C. The QMS process

| ID | Requirement | Source | Verified by |
|---|---|---|---|
| URS-18 | A controlled document is released only when every required role has signed its current content (by default Author, Approver and QA Representative), with the QA approver not its author, and nobody filling two rows of the same role. | SOP-002, QM-001 Appendix A | OQ, PQ-01 |
| URS-19 | Content that reaches the controlled branch without complete, valid signatures, or with an Approvals table that does not match them, is reported to QA within 15 minutes. | SOP-002 | OQ, PQ-02 |
| URS-20 | Anyone with the repository, the public keys of the service and of the confirmer, and the TSA's certificates can check every signature, including the login behind it, with standard tools, without the service. | 11.10(a), 11.70 | OQ, PQ-01 |
| URS-21 | Changes to the signer registry and the signing policy are themselves approved before they take effect. | 11.10(g), SOP-002 | OQ |

## D. Operation

| ID | Requirement | Source | Verified by |
|---|---|---|---|
| URS-22 | The service's own records (audit log, login evidence) are backed up and can be restored. | 11.10(c), SOP-004 Section 4.8.4 | OQ, PQ-04 |
| URS-23 | A change to Forgejo's protective settings is detected and reported. | 11.10(d), (g) | OQ, IQ-05 |
| URS-24 | The institution's login system asks for the password at a forced login and nothing completes one silently. | 11.200(a)(1) | PQ-03, procedure (login-system agreement) |
