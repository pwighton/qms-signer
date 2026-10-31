# Functional Specification: qms-signer

How qms-signer meets each user requirement (urs.md): its functions,
settings, data flows and interfaces (SOP-004 Section 4.6.1).  The design
plan, `20261026-forgejo-reauth-to-approve-via-signing-service.md`, gives
the reasons in full; section names below refer to it.

| ID | Function | Meets |
|---|---|---|
| FS-01 | **Signer registry.**  `.qms/signers.yaml` names each signer once, with one registry ID, their Forgejo account number and their institution-login identities (OIDC issuer and subject; SAML issuer and persistent NameID or a stable attribute).  No identity maps to two people.  Usernames and emails are never identity keys. (*Trust anchors*) | URS-01, URS-14 |
| FS-02 | **Identification.**  A person reaches the signing page by logging in with Forgejo (OAuth2); the service learns their account number, checks they can read the repository, and keeps a 30-minute session in its database. (Step 2) | URS-12 |
| FS-03 | **Signing page.**  Shows each controlled document as it will be signed, from the service's own copy, with raw HTML not rendered and invisible characters marked; offers only the rows the person may sign. (Step 3) | URS-05, URS-14 |
| FS-04 | **Intent.**  Sign records exactly what the person is about to sign, bound to the commit the page showed; its ID is the SHA-256 of the record; it expires after 10 minutes and is used once. (Step 3) | URS-13 |
| FS-05 | **Forced login.**  OIDC with `prompt=login` and `max_age=0`, the intent's ID as the nonce; SAML with `ForceAuthn`, the intent's ID in the request's ID; or the Forgejo password with an authenticator code.  The provider's reply is checked: signature, issuer, audience, binding to the intent, login time, and that the person who logged in is the person signing, by the registry the intent names. (Step 4, *Re-authentication methods*) | URS-03, URS-04 |
| FS-06 | **Lockout and alerts.**  Five failures within 15 minutes lock signing for 30 minutes and email QA and IT security; a login by someone else is reported at once. (Step 4) | URS-07 |
| FS-07 | **Re-check and signature.**  Before signing, everything is checked again (pull request, content, registry and policy versions, eligibility, freshness of the login).  Each row's record names the signer, the document and its content, the role and meaning, the time, the context and the login, is signed with the service's key, and stored as a git tag on the document's content. (Step 5, *Evidence format*) | URS-06, URS-13, URS-14 |
| FS-08 | **Timestamp.**  Each signature tag is timestamped by an RFC 3161 TSA; the token is stored in a second tag.  The service refuses to sign if its clock and the TSA's differ by more than the policy allows. (Step 5) | URS-09, URS-06 |
| FS-09 | **Atomic push and receipts.**  All tags of a signing are pushed in one atomic push; the signer and QA get a receipt. (Step 5) | URS-06, URS-16 |
| FS-10 | **Approvals table.**  When every row is signed, the bot fills each document's Name and Signature/Date cells with the legal name, meaning and TSA time, in one commit. (Step 6, *The Approvals table*) | URS-05 |
| FS-11 | **Status and merge.**  The `qms/signatures` status is *success* only when every row is signed and every table matches; branch protection requires it, and an up-to-date branch. (Step 7) | URS-18 |
| FS-12 | **Separation of duties.**  The policy's rules: the QA approver may not be the author, and nobody fills two rows of the same role. (*Trust anchors*) | URS-18 |
| FS-13 | **Check of `main`.**  Every 15 minutes the worker checks every controlled document on `main` against its signatures and table, and alerts QA to unsigned content or a mismatched table. (Step 8) | URS-19 |
| FS-14 | **Tag check.**  The worker confirms every signature, timestamp and anchor tag is still in Forgejo, pushes back a deleted one, and alerts. (Step 8) | URS-06, URS-09 |
| FS-15 | **Trust chain.**  A new version of the `.qms/` files counts only if it was signed by people eligible under the version before; the first version is fixed by the genesis pins. (*Trust anchors*) | URS-21 |
| FS-16 | **Audit log.**  One entry per event, each with the fingerprint of the one before; `audit-verify` checks the chain. (*The audit log*) | URS-09 |
| FS-17 | **Anchors.**  At most once a day by default, and only when the log has new entries (`[audit]`), the latest entry's fingerprint is timestamped, pushed as a signed `audit/<date>` tag and emailed to QA; `audit-verify` compares the log with every anchor. (*The audit log*) | URS-09 |
| FS-18 | **Evidence store.**  Each identity provider's signed reply is kept, with the keys or metadata needed to check it, named by the SHA-256 the record states. (Step 4) | URS-03, URS-11 |
| FS-19 | **Verifier.**  `qms-verify` checks every signature from the repository alone: the service's signature at TSA time, the timestamp, the content, the signer's eligibility, separation of duties, and the tables; its signature report lists every check. (*Tools for audits*) | URS-10, URS-20 |
| FS-20 | **Audit pack.**  `audit-report` gives, for a selection, the signatures with their login evidence checked again, the whole log's chain and anchors, and the log extract. (*Tools for audits*) | URS-09, URS-10 |
| FS-21 | **Archive.**  `export` writes a self-checking archive: the repository, the documents as plain files, the signature reports, the audit log, the evidence, the verifier, instructions for checking by hand, and a TSA-timestamped manifest. (*Tools for audits*) | URS-10, URS-11 |
| FS-22 | **Backups.**  The worker copies the database, the evidence and the mirrors every `[backup] interval_days`, keeps `keep`, and reports a failure; the signing key stays out. | URS-22 |
| FS-23 | **Forgejo settings check.**  `forgejo-audit`, weekly by default, compares Forgejo's protections, webhook, bot access and merge settings with the checklist, and names other repositories holding `.qms/` files. (*Forgejo configuration checklist*) | URS-23 |
| FS-24 | **Enrolment page.**  `/enroll` shows a person their Forgejo account number and institution-login identity, after a forced login, for QA to copy into the registry. | URS-01 |
EOF
awk 'length > 79 && !/^\|/ {print FILENAME": "FNR": "length}' fs.md