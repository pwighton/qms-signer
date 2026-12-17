#!/usr/bin/env bash
# Scenario 3 of DEMO.md: opens, as Carol, the pull request that undoes
# tamper-force-merge.sh.  Its status turns to success without new
# signatures; Carol then merges it.
set -euo pipefail
source "$(dirname "$0")/common.sh"
tamper revert
