#!/usr/bin/env bash
# The timestamping authority for native mode, with the demo key and chain.
set -euo pipefail
source "$(dirname "$0")/env.sh"

"$QMS_REPO/demo/tsa/make-demo-ca.sh" "$QMS_NATIVE_STATE/tsa"
cd "$QMS_NATIVE_STATE/tsa"
exec "$TSA_BIN" serve --host 127.0.0.1 --port "$QMS_PORT_TSA" \
    --timestamp-signer file --file-signer-key-path tsa-key.pem \
    --file-signer-passwd "$(cat tsa-key.passwd)" \
    --certificate-chain-path chain.pem --disable-ntp-monitoring
