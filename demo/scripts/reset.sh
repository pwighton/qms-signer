#!/usr/bin/env bash
# Throws the demo away and starts a fresh one: every signature, pull
# request, email and key is deleted.
#
#   demo/scripts/reset.sh             the compose demo
#   QMS_DEMO=native demo/scripts/reset.sh
#                                     native mode: deletes the state only;
#                                     stop its services first
set -euo pipefail
source "$(dirname "$0")/common.sh"

if [ "$mode" = native ]; then
    "$demo/native/reset.sh"
    echo "reset: now start the services and run demo/native/setup.sh" \
         "(demo/README.md)"
    exit 0
fi

compose down -v
# Returns once the setup step has finished: the signing service waits for
# it.
compose up -d --build
compose logs setup | tail -n 1
echo "reset: the demo is fresh; pull request #1 gets its status within" \
     "about 15 seconds"
