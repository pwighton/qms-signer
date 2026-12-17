#!/usr/bin/env bash
# Scenario 3 of DEMO.md: the Forgejo site administrator deletes a
# signature tag (the first by name, or the one given).  qms-signer pushes
# it back within a minute and reports it to QA and IT security.
set -euo pipefail
source "$(dirname "$0")/common.sh"
tamper delete-tag "$@"
