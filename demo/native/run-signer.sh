#!/usr/bin/env bash
# qms-signer's web app or worker for native mode, once the setup step has
# written its configuration.  Usage: run-signer.sh web|worker
set -euo pipefail
source "$(dirname "$0")/env.sh"

until [[ -f $QMS_STATE_DIR/setup-done.json ]]; do sleep 2; done
cd "$QMS_REPO"
case $1 in
    web) exec .venv/bin/qms-signer serve --bind "127.0.0.1:$QMS_PORT_SIGNER" ;;
    worker) exec .venv/bin/qms-signer worker ;;
esac
