#!/usr/bin/env bash
# Scenario 3 of DEMO.md: the Forgejo site administrator merges a change
# that nobody signed into main.  qms-signer reports it to QA within a
# minute.  Undo it with tamper-revert.sh.
set -euo pipefail
source "$(dirname "$0")/common.sh"
tamper force-merge
