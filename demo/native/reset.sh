#!/usr/bin/env bash
# Deletes everything native mode has made.  Stop the services first.
set -euo pipefail
source "$(dirname "$0")/env.sh"

rm -rf "$QMS_NATIVE_STATE"
rm -f "$KEYCLOAK_HOME/data/import/realm-demo.json"
echo "reset: removed $QMS_NATIVE_STATE"
