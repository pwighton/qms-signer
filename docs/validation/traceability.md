# Traceability Matrix: qms-signer

Each user requirement to the functions that meet it and the tests that
verify it (SOP-004 Section 4.6.3).  Every requirement has at least one
test or a named procedural control; every test module is linked to a
requirement through oq.md.

| Requirement | Functions | OQ tests | IQ / PQ | Procedure | Verified |
|---|---|---|---|---|---|
| URS-01 | FS-01, FS-24 | test_policy, test_service_oidc (enroll) | | WI-002 | `[ ]` |
| URS-02 | | | | WI-002 | `[ ]` |
| URS-03 | FS-05, FS-18 | test_service_oidc, test_service_saml, test_service_signing, e2e | PQ-01, PQ-03 | | `[ ]` |
| URS-04 | FS-05 | test_service_oidc, test_service_saml (wrong person) | PQ-03 | | `[ ]` |
| URS-25 | FS-14, FS-19, FS-25, FS-26 | test_loginevidence, test_loginkeys, test_verify_login, test_confirm, e2e (keys confirmed on a real runner) | IQ-13 to IQ-15, PQ-01 | WI-003, WI-005 | `[ ]` |
| URS-05 | FS-03, FS-10 | test_tablefill, test_tables, e2e scenarios | PQ-01 | | `[ ]` |
| URS-06 | FS-07, FS-08, FS-09, FS-14 | test_tagformat, test_verify, test_service_branch | PQ-02 | | `[ ]` |
| URS-07 | FS-06 | test_service_signing (lockout), test_service_oidc | PQ-02, PQ-03 | | `[ ]` |
| URS-08 | | | | Login-system agreement, WI-003 | `[ ]` |
| URS-09 | FS-08, FS-14, FS-16, FS-17 | test_service_signing (audit chain), test_service_anchor | PQ-01 | | `[ ]` |
| URS-10 | FS-19, FS-20, FS-21 | test_report, test_audit_pack, test_export | PQ-01 | | `[ ]` |
| URS-11 | FS-21, FS-25 | test_export (archived verifier, package files), e2e (archive) | PQ-01, IQ-16 | WI-004 | `[ ]` |
| URS-12 | FS-02 | test_service_app | | | `[ ]` |
| URS-13 | FS-04, FS-07 | test_service_signing (re-check, intent) | | | `[ ]` |
| URS-14 | FS-01, FS-03, FS-07 | test_policy, test_requirements, test_service_app | | | `[ ]` |
| URS-15 | | | | WI-001 to WI-003, SOP-016 | `[ ]` |
| URS-16 | FS-09 | test_service_signing (receipts) | | WI-001 | `[ ]` |
| URS-17 | | | | SOP-002 | `[ ]` |
| URS-18 | FS-11, FS-12 | test_requirements, test_service_pulls, e2e scenarios | PQ-01 | | `[ ]` |
| URS-19 | FS-13 | test_service_branch | PQ-02 | | `[ ]` |
| URS-20 | FS-19 | test_verify, test_verify_login, test_export (VERIFY.md) | PQ-01 | | `[ ]` |
| URS-21 | FS-15 | test_trust, test_service_signing (registry change) | | | `[ ]` |
| URS-22 | FS-22 | test_service_backup | PQ-04 | WI-003 | `[ ]` |
| URS-23 | FS-23 | test_forgejo_audit, e2e (settings check) | IQ-05 | WI-003 | `[ ]` |
| URS-24 | | | PQ-03 | Login-system agreement | `[ ]` |

`[Tick each row once its tests and steps have passed, and record any
deviation in the validation report.]`
