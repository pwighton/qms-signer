# Performance Qualification: qms-signer

Verifies that qms-signer performs as expected in production, with the
real signers and the real login system, before the first real signature
(SOP-004 Section 4.6.2).  PQ-01 and PQ-02 use a throw-away repository with
a dummy SOP, set up like the QMS repository and added to qms-signer's
configuration for the test.

| Date | `[date]` | Repository used | `[name]` | Testers | `[names]` |
|---|---|---|---|---|---|

## PQ-01: Dry run

| Step | Action | Expected result | Actual | Pass/Fail |
|---|---|---|---|---|
| 1 | The author opens a pull request with the dummy SOP, from a new branch | The bot comment and the `qms/signatures` status appear within minutes | | |
| 2 | With the confirmer's runner stopped (by the forge's administrator), the first signer signs their row | The login asks for the password; a receipt arrives; the row is shown as signed and waiting, and the status stays *pending*.  After about 20 minutes QA gets "a login could NOT be confirmed" | | |
| 3 | The administrator starts the runner; `qms-signer confirm-keys` on the server | Within minutes the signature counts, and QA gets "the login system's signing key was confirmed" | | |
| 4 | Each other signer signs their row, by each login method in use | The login asks for the password; a receipt arrives; the comment counts the signature (the first signature by another method waits a few minutes for its own confirmation) | | |
| 5 | After the last signature | The bot fills the Approvals table in one commit; the status turns *success* | | |
| 6 | QA merges | The merge succeeds; `main` shows the filled table | | |
| 7 | `qms-verify report main --doc <dummy>` on a fresh clone | `Result: OK`, with the check `login` passed for each signature | | |
| 8 | `qms-signer audit-report --doc <dummy> -o <folder>` | Each signature's login evidence `OK`, naming a confirmed key; the chain intact | | |
| 9 | `qms-signer export <folder>`, then follow its `VERIFY.md` for the archived verifier and by hand for one signature | Every step verifies | | |

## PQ-02: Break-it tests

| Step | Action | Expected result | Actual | Pass/Fail |
|---|---|---|---|---|
| 1 | Enter wrong passwords at a signing until lockout | Signing locks; QA and IT security get the alert (and, for the institution login, the login system's own report) | | |
| 2 | As a site admin, post a fake *success* status and force a merge of unsigned content | QA's "unsigned content on main" alert within 15 minutes | | |
| 3 | Type a name and date into a table by hand and force a merge | Reported as a mismatched table | | |
| 4 | Delete a `sig/` tag (lifting its protection as a site admin) | The worker pushes it back and alerts | | |

## PQ-03: Login-system test

For each institution-login method in use, from a signer's usual computer
and browser (docs/login-system-requirements.md, L1 to L3, L11 and L17):

| Step | Action | Expected result | Actual | Pass/Fail |
|---|---|---|---|---|
| 1 | With a login session already open, start a signing | The password is asked for | | |
| 2 | Enter a wrong password | Refused | | |
| 3 | Enter another person's credentials, with a session open | Refused | | |
| 4 | The same, after logging out of the login system only | Refused by qms-signer as the wrong person; QA and IT security alerted | | |
| 5 | Repeat the forced login twice, minutes apart | The login time in the evidence changes (for SAML, see the note on Keycloak in L3) | | |
| 6 | Read what the login system sent: `git cat-file blob ev/<hash>` for one signature by each method, decoding the ID token's middle part or reading the SAML Response (L17) | Only attributes the institute accepts in its permanent record.  If not, central IT narrows what it releases to qms-signer, and this step is repeated before the first real signature | | |

Record the identity provider, its version and the configuration tested:
`[details]`.  Repeat this test whenever central IT changes the login
system, and at periodic review (WI-003).

## PQ-04: Restore from a backup

| Step | Action | Expected result | Actual | Pass/Fail |
|---|---|---|---|---|
| 1 | Restore the latest backup onto a test server, as `deploy/README.md` says | The service starts | | |
| 2 | `qms-signer audit-verify` | The chain intact; the anchors match | | |
| 3 | `qms-signer audit-report --doc <dummy>` | The login evidence checks out | | |
| 4 | Sign a new dummy change | The signature counts, with no new confirmation asked for: the restored service knows the confirmed key from the repository | | |

Deviations: `[none, or each with its investigation, resolution and
retest]`

| Role | Name | Signature | Date |
|---|---|---|---|
| Tester | | | |
| Reviewed (QA) | | | |
