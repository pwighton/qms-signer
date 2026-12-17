# Operational Qualification: qms-signer

Verifies that qms-signer functions as specified, including its data
integrity controls: the audit trail, access controls and electronic
signatures (SOP-004 Section 4.6.2).  The tests are qms-signer's own
automated tests, derived from the requirements and functions
(traceability.md), run against the validated version.

## How to run

On a test machine with the validated source commit, installed as the
README says (`.[service,saml,dev,browser]`, `playwright install
chromium`):

1. **Unit and integration tests**, which need no network:
   ```
   .venv/bin/python -m pytest -q tests/unit tests/integration
   ```
   Expected: every test passes; none skipped except where noted below.
2. **End-to-end tests**, against a running copy of the system (the demo
   in `demo/`, started fresh, or a test installation with the same
   versions of Forgejo and the login system):
   ```
   QMS_DEMO=compose QMS_DEMO_PINS=<pins> \
       .venv/bin/python -m pytest -q tests/e2e -m demo
   ```
   Expected: every test passes; the two Forgejo password tests run only
   in native mode and are otherwise skipped.

Keep the full output with this record.

## What the tests cover

| Test module | Covers |
|---|---|
| `tests/unit/test_tagformat.py`, `test_docparse.py`, `test_tablefill.py`, `test_textcheck.py` | The record and tag format, the canonical form, the Approvals table, hidden characters (FS-03, FS-07, FS-10) |
| `tests/unit/test_policy.py`, `test_requirements.py` | The registry, roles, separation of duties (FS-01, FS-12) |
| `tests/unit/test_sshsig.py`, `test_tsa.py` | The service's signature and the timestamp (FS-07, FS-08) |
| `tests/integration/test_verify.py`, `test_trust.py`, `test_tables.py`, `test_report.py`, `test_cli.py` | The verifier, the trust chain, the signature report (FS-15, FS-19) |
| `tests/unit/test_loginevidence.py`, `test_loginkeys.py` | The login evidence object; ID tokens checked with openssl; the confirmation record (FS-25, FS-26) |
| `tests/integration/test_verify_login.py` | The verifier's login check: a signature waits without a confirmation; a reply signed with the administrator's own key, or a confirmation signed with the service's key, never counts; the reply must be for this signing, person and time (FS-19, FS-26) |
| `tests/integration/test_confirm.py` | The confirmer: only a published key that verifies the reply is confirmed; the service asks, watches, gives up, asks again, and tells QA; a waiting row is offered to no one else (FS-26) |
| `tests/integration/test_service_app.py`, `test_service_pulls.py` | Identification, the signing page, statuses and comments (FS-02, FS-03, FS-11) |
| `tests/integration/test_service_signing.py` | Intents, the Forgejo password method, lockout, the re-check, the push, receipts, the fill commit, the audit chain (FS-04 to FS-10, FS-16) |
| `tests/integration/test_service_oidc.py`, `test_service_saml.py` | The forced login by OIDC and SAML, the wrong person, bad replies, evidence in the repository and the store (FS-05, FS-06, FS-18, FS-25) |
| `tests/integration/test_service_branch.py` | The check of `main` and of tags (FS-13, FS-14) |
| `tests/integration/test_service_anchor.py` | Anchors; a rewritten log no longer matches (FS-17) |
| `tests/integration/test_audit_pack.py`, `test_export.py` | The audit pack and the archive, including the archived verifier and VERIFY.md (FS-20, FS-21) |
| `tests/integration/test_service_backup.py`, `tests/unit/test_forgejo_audit.py` | Backups and restore; the Forgejo settings check (FS-22, FS-23) |
| `tests/e2e/` | Scenarios 1 and 2 end to end with the real Forgejo and Keycloak, in a real browser too, with Keycloak's keys confirmed by the workflow on a real runner; the settings check, anchors, audit pack and archive against the running system, the archived verifier checking SAML logins from the archive's own package files |

## Record

| Source commit | Date | Unit and integration | End to end | Run by |
|---|---|---|---|---|
| `[commit]` | `[date]` | `[n] passed` | `[n] passed, [n] skipped` | `[name]` |

Deviations: `[none, or each with its investigation, resolution and
retest]`

| Role | Name | Signature | Date |
|---|---|---|---|
| Software Lead | | | |
| Reviewed (QA) | | | |
