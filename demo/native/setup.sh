#!/usr/bin/env bash
# Runs the setup step against the native services (once they are up).
set -euo pipefail
source "$(dirname "$0")/env.sh"

cd "$QMS_REPO"
if [ ! -f "$QMS_VERIFIER_PACKAGES/requirements.txt" ]; then
    "$QMS_REPO/.venv/bin/python" -m qms_signer.cli.signer_main \
        verifier-packages "$QMS_VERIFIER_PACKAGES"
fi
exec "$QMS_REPO/.venv/bin/python" -m demo.seed
