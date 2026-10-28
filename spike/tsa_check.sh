#!/usr/bin/env bash
# Phase 0, item 6: the TSA's tokens verify with `openssl ts`, at genTime.
#
# Usage: tsa_check.sh <tsa-url> <dir with root.pem and tsa-cert.pem> [openssl]
set -uo pipefail

url=${1:?tsa url}
ca=${2:?ca dir}
ossl=${3:-openssl}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0

check() {  # check <name> <expected: ok|fail> <command...>
    local name=$1 want=$2
    shift 2
    if "$@" > "$work/out" 2>&1; then got=ok; else got=fail; fi
    if [[ $got == "$want" ]]; then
        echo "PASS  $name ($got)"
    else
        echo "FAIL  $name (wanted $want, got $got)"
        sed 's/^/      /' "$work/out"
        fail=1
    fi
}

echo "openssl: $($ossl version)"
printf 'example tag bytes\n' > "$work/data"
printf 'other bytes\n' > "$work/other"

$ossl ts -query -data "$work/data" -sha256 -cert -out "$work/req.tsq"
curl -sf -H 'Content-Type: application/timestamp-query' \
    --data-binary @"$work/req.tsq" "$url" -o "$work/resp.tsr" \
    || { echo "FAIL  request"; exit 1; }

gentime=$($ossl ts -reply -in "$work/resp.tsr" -text \
    | sed -n 's/^Time stamp: //p')
epoch=$(date -u -d "$gentime" +%s)
echo "genTime: $gentime ($epoch)"

verify=($ossl ts -verify -in "$work/resp.tsr" -CAfile "$ca/root.pem"
        -untrusted "$ca/tsa-cert.pem")
check "verify" ok "${verify[@]}" -data "$work/data"
check "verify -attime genTime" ok "${verify[@]}" -data "$work/data" \
    -attime "$epoch"
check "verify -attime after TSA cert expiry" fail "${verify[@]}" \
    -data "$work/data" -attime $((epoch + 6 * 365 * 86400))
check "token over different bytes" fail "${verify[@]}" -data "$work/other"
$ossl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$work/other-key.pem" -subj "/CN=Other root" -days 30 \
    -out "$work/other-root.pem" 2> /dev/null
check "untrusted root" fail $ossl ts -verify -in "$work/resp.tsr" \
    -data "$work/data" -CAfile "$work/other-root.pem" \
    -untrusted "$ca/tsa-cert.pem" -attime "$epoch"

exit $fail
