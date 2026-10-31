# Design Specification: qms-signer

SOP-004 Section 4.6.1 allows the design documentation produced during
development to serve as the Design Specification for Category 5
software.  This document says where that documentation is, for the
version validated.

| | |
|---|---|
| Version validated | qms-signer `[version]`, source commit `[commit]` |
| Design plan | `20261026-forgejo-reauth-to-approve-via-signing-service.md` |
| Build plan | `20261028-forgejo-reauth-to-approve-via-signing-service--implementation-plan.md` |

| Design element | Where it is documented |
|---|---|
| Architecture: Forgejo, the signing service, the identity provider, the TSA | Design plan, *How it works*, Steps 1 to 8 |
| Signature record and tag format; canonical form (`approvals-v1`, `whole-file`) | Design plan, *Evidence format*; `qms_signer/core/tagformat.py`, `docparse.py` |
| Trust chain and genesis pins | Design plan, *Trust anchors*, Rollout Phase 4; `core/trust.py` |
| Requirements per document, separation of duties | Design plan, *The policy file*; `core/requirements.py`, `core/policy.py` |
| Verification algorithm | Design plan, *Evidence format*; `core/verify.py` |
| Intents, re-authentication methods, evidence store | Design plan, Steps 3 and 4, *Re-authentication methods*; `service/intents.py`, `service/auth/`, `service/evidence.py` |
| Database tables, routes, configuration | Design plan, *Code layout*; `service/db.py`, `service/app.py`, `service/config.py`, `deploy/config.example.toml` |
| Audit log and anchors | Design plan, *The audit log*; `service/audit.py`, `service/anchor.py` |
| Audit pack, archive, backups, settings check | Design plan, *Tools for audits*; `service/audit_pack.py`, `export.py`, `backup.py`, `forgejo_audit.py` |
| What the login system must do | `docs/login-system-requirements.md` |
| Forgejo settings | Design plan, *Forgejo configuration checklist* |
| Threats considered | Design plan, *Threat model* |
| Dependencies and their pinned versions | `pyproject.toml`; installed with `--uploaded-prior-to` (README.md) |
| Deployment | `deploy/README.md`, the systemd units and nginx site |
