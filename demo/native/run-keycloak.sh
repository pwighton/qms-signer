#!/usr/bin/env bash
# Keycloak for native mode: an in-memory database, so the realm is imported
# afresh on every start, as in the container.
set -euo pipefail
source "$(dirname "$0")/env.sh"

mkdir -p "$KEYCLOAK_HOME/data/import"
cp "$QMS_REPO/demo/keycloak/realm-demo.json" \
   "$KEYCLOAK_HOME/data/import/realm-demo.json"
exec "$KEYCLOAK_HOME/bin/kc.sh" start-dev --db=dev-mem --import-realm \
    --http-host=127.0.0.1 --http-port="$QMS_PORT_KEYCLOAK" \
    --http-management-port="$QMS_PORT_KEYCLOAK_MANAGEMENT" \
    --hostname="$QMS_KEYCLOAK_URL"
