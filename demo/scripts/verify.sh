#!/usr/bin/env bash
# Scenario 4 of DEMO.md: runs qms-verify on a fresh clone of the demo's
# repository, against the genesis pins.  The arguments are qms-verify's:
#
#   demo/scripts/verify.sh ref origin/main
#   demo/scripts/verify.sh report origin/main --doc SOP-002
#
# With compose it runs in the signer-web container, which has qms-verify
# and its tools; the clone is new and shares nothing with the service but
# the pins.
set -euo pipefail
source "$(dirname "$0")/common.sh"

if [ "$mode" = compose ]; then
    compose exec -T signer-web sh -c '
        rm -rf /tmp/obs-qms &&
        git clone -q http://forgejo:3000/demo-institute/obs-qms.git \
            /tmp/obs-qms &&
        exec qms-verify --repo /tmp/obs-qms --pins /state/pins.toml "$@"
    ' sh "$@"
else
    source "$demo/native/env.sh"
    clone=$(mktemp -d)
    trap 'rm -rf "$clone"' EXIT
    git clone -q "$QMS_FORGEJO_URL/demo-institute/obs-qms.git" "$clone"
    "$repo/.venv/bin/qms-verify" --repo "$clone" \
        --pins "$QMS_STATE_DIR/pins.toml" "$@"
fi
