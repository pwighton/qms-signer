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
| 2 | Each signer signs their row, by each login method in use | The login asks for the password; a receipt arrives; the comment counts the signature | | |
| 3 | After the last signature | The bot fills the Approvals table in one commit; the status turns *success* | | |
| 4 | QA merges | The merge succeeds; `main` shows the filled table | | |
| 5 | `qms-verify report main --doc <dummy>` on a fresh clone | `Result: OK` | | |
| 6 | `qms-signer audit-report --doc <dummy> -o <folder>` | Each signature's login evidence `OK`; the chain intact | | |
| 7 | `qms-signer export <folder>`, then follow its `VERIFY.md` by hand for one signature | Every step verifies | | |

## PQ-02: Break-it tests

| Step | Action | Expected result | Actual | Pass/Fail |
|---|---|---|---|---|
| 1 | Enter wrong passwords at a signing until lockout | Signing locks; QA and IT security get the alert (and, for the institution login, the login system's own report) | | |
| 2 | As a site admin, post a fake *success* status and force a merge of unsigned content | QA's "unsigned content on main" alert within 15 minutes | | |
| 3 | Type a name and date into a table by hand and force a merge | Reported as a mismatched table | | |
| 4 | Delete a `sig/` tag (lifting its protection as a site admin) | The worker pushes it back and alerts | | |

## PQ-03: Login-system test

For each institution-login method in use, from a signer's usual computer
and browser (docs/login-system-requirements.md, L1 to L3 and L11):

| Step | Action | Expected result | Actual | Pass/Fail |
|---|---|---|---|---|
| 1 | With a login session already open, start a signing | The password is asked for | | |
| 2 | Enter a wrong password | Refused | | |
| 3 | Enter another person's credentials, with a session open | Refused | | |
| 4 | The same, after logging out of the login system only | Refused by qms-signer as the wrong person; QA and IT security alerted | | |
| 5 | Repeat the forced login twice, minutes apart | The login time in the evidence changes (for SAML, see the note on Keycloak in L3) | | |

Record the identity provider, its version and the configuration tested:
`[details]`.  Repeat this test whenever central IT changes the login
system, and at periodic review (WI-003).

## PQ-04: Restore from a backup

| Step | Action | Expected result | Actual | Pass/Fail |
|---|---|---|---|---|
| 1 | Restore the latest backup onto a test server, as `deploy/README.md` says | The service starts | | |
| 2 | `qms-signer audit-verify` | The chain intact; the anchors match | | |
| 3 | `qms-signer audit-report --doc <dummy>` | The login evidence checks out | | |

Deviations: `[none, or each with its investigation, resolution and
retest]`

| Role | Name | Signature | Date |
|---|---|---|---|
| Tester | | | |
| Reviewed (QA) | | | |
