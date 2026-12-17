# Settings for running the demo without Docker.  Sourced by the scripts in
# this folder.  Everything listens on localhost with its own port.  The
# passwords and secrets here are for the demo only.

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export QMS_REPO
QMS_REPO=$(cd "$here/../.." && pwd)
export QMS_NATIVE_STATE=${QMS_NATIVE_STATE:-$here/state}

# The pinned components, downloaded in Phase 0 (docs/phase0.md).
opt=${QMS_OPT:-$HOME/.local/opt}
export FORGEJO_BIN=$opt/forgejo-17.0.2/forgejo
export KEYCLOAK_HOME=$opt/keycloak-26.8.1
export JAVA_HOME=$opt/jdk-25.0.4.1+1
export TSA_BIN=$opt/timestamp-server-2.1.4/timestamp-server
export MAILPIT_BIN=$opt/mailpit-1.31.5/mailpit
export RUNNER_BIN=$opt/forgejo-runner-13.3.0/forgejo-runner
export QMS_XMLSEC1=$opt/xmlsec1-env/bin/xmlsec1
# The package files an archive's verifier checks SAML logins with
# (`qms-signer verifier-packages`); setup.sh downloads them once.
export QMS_VERIFIER_PACKAGES=${QMS_VERIFIER_PACKAGES:-$opt/qms-verifier-packages}

# Ports.  QMS_NATIVE_PORT_OFFSET moves them all, so native mode can run
# beside the compose demo (for example 10000: Forgejo on 13000).  Use the
# same offset for setup.sh, reset.sh and the tests.
offset=${QMS_NATIVE_PORT_OFFSET:-0}
export QMS_PORT_FORGEJO=$((3000 + offset))
export QMS_PORT_KEYCLOAK=$((8080 + offset))
export QMS_PORT_KEYCLOAK_MANAGEMENT=$((9000 + offset))
export QMS_PORT_MAILPIT=$((8025 + offset))
export QMS_PORT_SMTP=$((1025 + offset))
export QMS_PORT_TSA=$((3004 + offset))
export QMS_PORT_SIGNER=$((8000 + offset))

# Addresses.  Browsers and services use the same ones in native mode.
export QMS_FORGEJO_URL=http://localhost:$QMS_PORT_FORGEJO
export QMS_FORGEJO_INTERNAL=$QMS_FORGEJO_URL
export QMS_KEYCLOAK_URL=http://localhost:$QMS_PORT_KEYCLOAK
export QMS_KEYCLOAK_INTERNAL=$QMS_KEYCLOAK_URL
export QMS_SIGNER_URL=http://localhost:$QMS_PORT_SIGNER
export QMS_SIGNER_INTERNAL=http://127.0.0.1:$QMS_PORT_SIGNER
export QMS_TSA_URL=http://127.0.0.1:$QMS_PORT_TSA/api/v1/timestamp
export QMS_TSA_ROOT=$QMS_NATIVE_STATE/tsa/root.pem
export QMS_SMTP_HOST=127.0.0.1
export QMS_SMTP_PORT=$QMS_PORT_SMTP
export QMS_MAILPIT_URL=http://localhost:$QMS_PORT_MAILPIT
export QMS_KEYCLOAK_DISCOVERY
QMS_KEYCLOAK_DISCOVERY=$QMS_KEYCLOAK_INTERNAL/realms/demo
QMS_KEYCLOAK_DISCOVERY+=/.well-known/openid-configuration

# The setup step's inputs and outputs, and the signing service's
# configuration, which the setup step writes.
export QMS_STATE_DIR=$QMS_NATIVE_STATE/signer
export QMS_SIGNER_CONFIG=$QMS_STATE_DIR/config.toml
export QMS_OBS_QMS_BUNDLE=$QMS_REPO/demo/obs-qms.bundle
# The confirmer's side (its key, and its runner), kept apart from the
# signing service's state.
export QMS_CONFIRM_STATE=$QMS_NATIVE_STATE/confirmer
export QMS_CONFIRM_BIN=$QMS_REPO/.venv/bin/qms-confirm

# Demo-only credentials (the same as demo/.env for compose).
export QMS_ADMIN_USER=qms-admin
export QMS_ADMIN_PASSWORD=qms-admin-demo
export QMS_FORGEJO_CLIENT_SECRET=forgejo-demo-secret
export QMS_SIGNER_OIDC_SECRET=qms-signer-oidc-demo-secret
export KC_BOOTSTRAP_ADMIN_USERNAME=kc-admin
export KC_BOOTSTRAP_ADMIN_PASSWORD=kc-admin-demo-1
export TSA_KEY_PASSWORD=tsa-demo-key-password
