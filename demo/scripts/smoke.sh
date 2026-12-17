#!/usr/bin/env bash
# Checks the whole demo: runs the end-to-end tests (tests/e2e), which
# follow the walkthrough's scenarios in DEMO.md.  They sign and merge, so
# they need a fresh demo and leave a used one.
#
#   demo/scripts/smoke.sh --fresh     reset the compose demo, then test it
#   demo/scripts/smoke.sh             test the demo as it stands
#   QMS_DEMO=native demo/scripts/smoke.sh
#                                     native mode, with its services up
#
# Further arguments go to pytest (for example -x, or -k scenario).
# Needs the development installation (.venv, see README.md) and, on this
# machine, xmlsec1: the tests verify the signatures here, as a second
# opinion to the service's.
set -euo pipefail
source "$(dirname "$0")/common.sh"

fresh=no
if [ "${1:-}" = --fresh ]; then
    fresh=yes
    shift
fi

python=$repo/.venv/bin/python
if [ ! -x "$python" ]; then
    echo "smoke: $python is missing; install qms-signer for development" \
         "first (README.md, Tests)" >&2
    exit 2
fi

cd "$repo"
if [ "$mode" = native ]; then
    if [ "$fresh" = yes ]; then
        echo "smoke: --fresh is for the compose demo; for native mode see" \
             "demo/README.md" >&2
        exit 2
    fi
    source "$demo/native/env.sh"
    QMS_DEMO=native exec "$python" -m pytest -q tests/e2e -m demo "$@"
fi

if [ "$fresh" = yes ]; then
    "$scripts/reset.sh"
fi
# The genesis pins, which the tests verify signatures against; each setup
# makes new ones.
pins=$(mktemp --suffix=.toml)
trap 'rm -f "$pins"' EXIT
if ! compose cp setup:/state/pins.toml "$pins" > /dev/null 2>&1; then
    echo "smoke: could not copy the pins out of the demo; is it up?" \
         "(docker compose up -d, or --fresh)" >&2
    exit 2
fi
QMS_DEMO=compose QMS_DEMO_PINS=$pins "$python" -m pytest -q tests/e2e \
    -m demo "$@"
