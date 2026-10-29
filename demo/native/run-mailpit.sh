#!/usr/bin/env bash
# Mailpit for native mode: receives every email the demo sends.
set -euo pipefail
source "$(dirname "$0")/env.sh"

mkdir -p "$QMS_NATIVE_STATE"
exec "$MAILPIT_BIN" --listen "127.0.0.1:$QMS_PORT_MAILPIT" \
    --smtp "127.0.0.1:$QMS_PORT_SMTP" \
    --database "$QMS_NATIVE_STATE/mailpit.db"
