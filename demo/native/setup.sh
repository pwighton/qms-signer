#!/usr/bin/env bash
# Runs the setup step against the native services (once they are up).
set -euo pipefail
source "$(dirname "$0")/env.sh"

cd "$QMS_REPO"
exec "$QMS_REPO/.venv/bin/python" -m demo.seed
