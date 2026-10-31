# Installation Qualification: qms-signer

Verifies that qms-signer is installed correctly on the production server,
that every component is present, and that the installed version is the
validated one (SOP-004 Section 4.6.2).  Run as root or the `qms-signer`
user on the server; keep each command's output with this record.

| Server | `[host name]` | Date | `[date]` | Tester | `[name]` |
|---|---|---|---|---|---|

| Step | Action | Expected result | Actual result | Pass/Fail | Initials, date |
|---|---|---|---|---|---|
| IQ-01 | `/opt/qms-signer/venv/bin/pip show qms-signer` | The validated version `[version]` | | | |
| IQ-02 | `/opt/qms-signer/venv/bin/pip freeze` | Every package at the version pinned for this release | | | |
| IQ-03 | `git --version; ssh -V; openssl version; xmlsec1 --version` | git, OpenSSH 8.1 or later, OpenSSL 3, and xmlsec1 if SAML is used | | | |
| IQ-04 | `qms-signer check-config` | Ends with `ok`; names the repositories, login methods, anchor, settings check and backups as configured | | | |
| IQ-05 | `qms-signer forgejo-audit` | `0 problems`; each item listed to check by hand checked and recorded here | | | |
| IQ-06 | `ssh-keygen -l -f /etc/qms-signer/service-key.pub`, and the same key in `.qms/allowed_signers` on `main` | One fingerprint, recorded, present in `allowed_signers` | | | |
| IQ-07 | Compare `[[repo]] genesis_commit` and `genesis_blobs` in the configuration with the signed genesis record | Identical | | | |
| IQ-08 | `systemctl status qms-signer-web qms-signer-worker` | Both active, enabled | | | |
| IQ-09 | Open `https://[signer]/healthz` | All checks `ok`, over TLS with a valid certificate | | | |
| IQ-10 | Ask the TSA for a timestamp (any signing in PQ-01 does); compare its root with `.qms/tsa-roots.pem` | The token verifies against `tsa-roots.pem` | | | |
| IQ-11 | Confirm the institution's backup system copies `[backup] folder` off the server | A copy exists elsewhere | | | |
| IQ-12 | File permissions: `/etc/qms-signer/*` secrets and the key are `0600`, owned by `qms-signer` | As expected | | | |

Deviations: `[none, or each with its investigation and resolution]`

| Role | Name | Signature | Date |
|---|---|---|---|
| Tester | | | |
| Reviewed (QA) | | | |
