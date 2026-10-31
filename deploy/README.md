# Running qms-signer on a server

These files install qms-signer on a small Linux server of its own, behind
nginx.  The design plan's *Rollout at an institute* says what comes before
(Forgejo, the signers, the genesis record) and WI-003 how it is run.

| File | Goes to |
|---|---|
| `config.example.toml` | `/etc/qms-signer/config.toml` |
| `qms-signer-web.service`, `qms-signer-worker.service` | `/etc/systemd/system/` |
| `nginx-site.conf` | `/etc/nginx/sites-available/qms-signer` |

## Installing

1. A user and folders:
   ```
   useradd --system --home /var/lib/qms-signer qms-signer
   install -d -o qms-signer -g qms-signer -m 0700 /var/lib/qms-signer
   install -d -o root -g qms-signer -m 0750 /etc/qms-signer
   ```
2. The programs it calls: `git`, `ssh-keygen`, `openssl`, and for SAML
   `xmlsec1` (Debian: `apt install git openssh-client openssl xmlsec1`).
3. qms-signer itself, in a virtual environment, with dependencies no newer
   than the pinned release date:
   ```
   python3 -m venv /opt/qms-signer/venv
   /opt/qms-signer/venv/bin/pip install --uploaded-prior-to <date> \
       '/path/to/qms-signer[service,saml]'
   ```
4. The service's signing key, made on this server and never copied
   anywhere but its custody backup (WI-003); record its fingerprint:
   ```
   ssh-keygen -t ed25519 -N '' -C qms-signing-service \
       -f /etc/qms-signer/service-key
   chown qms-signer: /etc/qms-signer/service-key*
   ssh-keygen -l -f /etc/qms-signer/service-key.pub
   ```
5. The configuration, from `config.example.toml`, and each secret file it
   names, owned by `qms-signer` with mode `0600`.
6. Check, then start:
   ```
   sudo -u qms-signer /opt/qms-signer/venv/bin/qms-signer check-config
   systemctl enable --now qms-signer-web qms-signer-worker
   ```
7. nginx with a TLS certificate for the service's name, from
   `nginx-site.conf`; `nginx -t`, then reload.
8. Run `qms-signer forgejo-audit` once by hand and keep its output with the
   installation records (IQ, `docs/validation/`).

## Running

- **Logs:** `journalctl -u qms-signer-web -u qms-signer-worker`.
- **Housekeeping**, done by the worker when its settings say it is due:
  the audit-log anchor (`[audit]`), the Forgejo settings check
  (`[forgejo_audit]`) and backups (`[backup]`).  Each emails QA.
- **Backups** go to `[backup] folder` on this server.  Have the
  institution's backup system copy that folder elsewhere; a backup on the
  same disk does not survive the disk.  The signing key and secrets are
  not in them: they are kept under key custody.
- **Restoring** from a backup: stop both services; copy `qms-signer.db`
  and `evidence/` into `/var/lib/qms-signer`; clone each bundle in
  `mirror/` with `git clone --mirror` to
  `/var/lib/qms-signer/mirror/<owner>/<name>.git`; put back the
  configuration and the secret files; start the services; then run
  `qms-signer audit-verify`.
- **Upgrading:** install the new version into the virtual environment,
  `check-config`, restart both services, and repeat the validation that
  WI-003 asks for after a change.
