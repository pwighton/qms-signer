#!/usr/bin/env bash
# The confirmer's Forgejo Actions runner for native mode (demo/runner).
set -euo pipefail
source "$(dirname "$0")/env.sh"
exec "$QMS_REPO/demo/runner/start.sh"
