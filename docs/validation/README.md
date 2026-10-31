# Validation package for qms-signer

Templates for validating qms-signer under SOP-004, as Category 5 (custom)
software holding Part 11 electronic signatures.  SOP-004 Section 4.5.4
lists what Category 5 needs; each document below answers one item.  Parts
qms-signer can supply are filled in; what only the institute can know
(names, dates, results, approvals) is marked `[like this]`.

| Document | SOP-004 | Filled in by qms-signer | The institute adds |
|---|---|---|---|
| [validation-plan.md](validation-plan.md) | 4.4.1 | System description, approach, deliverables | Classification, roles, timeline, approval |
| [urs.md](urs.md) | 4.6.1 | The user requirements, from Part 11, SOP-002 and QM-001 | Review and approval; any local requirements |
| [fs.md](fs.md) | 4.6.1 | How qms-signer meets each requirement | Review and approval |
| [ds.md](ds.md) | 4.6.1 | Where the design is documented | Review and approval |
| [iq.md](iq.md) | 4.6.2 | The installation checks and expected results | Actual results, sign-off |
| [oq.md](oq.md) | 4.6.2 | The automated tests, and how to run them | The run's record, deviations |
| [pq.md](pq.md) | 4.6.2 | The dry run, the break-it tests, the login-system test | Actual results, sign-off |
| [traceability.md](traceability.md) | 4.6.3 | Each requirement to its functions and tests | Confirmation that all passed |
| [validation-report.md](validation-report.md) | 4.6.4 | The headings | Everything else |

**The order** follows the design plan's *Rollout at an institute*,
Phase 5.  SOP-004 is not yet in effect when the system is first
validated, because the QMS is released with it; so the director and QA
approve this plan as a stand-alone plan that follows SOP-004 as drafted,
the validation is done before first use, and after the first release QA
records that it meets the now-effective SOP-004 (Phase 6).

**Repeat** the login-system test (PQ-03) whenever central IT changes the
login system and at periodic review, and the IQ, OQ and PQ after an
upgrade of qms-signer, Forgejo or the login system (WI-003).
