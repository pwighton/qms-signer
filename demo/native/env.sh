# Settings for running the demo without Docker.  Sourced by the scripts in
# this folder.  Everything listens on localhost with its own port.  The
# passwords and secrets here are for the demo only.

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export QMS_REPO
QMS_REPO=$(cd "$here/../.." && pwd)
export QMS_NATIVE_STATE=${QMS_NATIVE_STATE:-$here/state}

# The pinned components, downloaded in Phase 0 (docs/phase0.md).
opt=${QMS_OPT:-$HOME/.local/opt}
export FORGEJO_BIN=$opt/forgejo-16.0.6/forgejo
export KEYCLOAK_HOME=$opt/keycloak-26.8.1
export JAVA_HOME=$opt/jdk-25.0.4.1+1
export TSA_BIN=$opt/timestamp-server-2.1.4/timestamp-server
export MAILPIT_BIN=$opt/mailpit-1.31.5/mailpit

# Addresses.  Browsers and services use the same ones in native mode.
export QMS_FORGEJO_URL=http://localhost:3000
export QMS_FORGEJO_INTERNAL=http://localhost:3000
export QMS_KEYCLOAK_URL=http://localhost:8080
export QMS_KEYCLOAK_INTERNAL=http://localhost:8080
export QMS_SIGNER_URL=http://localhost:8000
export QMS_SIGNER_INTERNAL=http://127.0.0.1:8000
export QMS_TSA_URL=http://127.0.0.1:3004/api/v1/timestamp
export QMS_TSA_ROOT=$QMS_NATIVE_STATE/tsa/root.pem
export QMS_SMTP_HOST=127.0.0.1
export QMS_SMTP_PORT=1025
export QMS_KEYCLOAK_DISCOVERY
QMS_KEYCLOAK_DISCOVERY=$QMS_KEYCLOAK_INTERNAL/realms/demo
QMS_KEYCLOAK_DISCOVERY+=/.well-known/openid-configuration

# The setup step's inputs and outputs.
export QMS_STATE_DIR=$QMS_NATIVE_STATE/signer
export QMS_OBS_QMS_BUNDLE=$QMS_REPO/demo/obs-qms.bundle

# Demo-only credentials (the same as demo/.env for compose).
export QMS_ADMIN_USER=qms-admin
export QMS_ADMIN_PASSWORD=qms-admin-demo-1
export QMS_FORGEJO_CLIENT_SECRET=forgejo-demo-secret
export QMS_SIGNER_OIDC_SECRET=qms-signer-oidc-demo-secret
export KC_BOOTSTRAP_ADMIN_USERNAME=kc-admin
export KC_BOOTSTRAP_ADMIN_PASSWORD=kc-admin-demo-1
export TSA_KEY_PASSWORD=tsa-demo-key-password
