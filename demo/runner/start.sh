#!/usr/bin/env bash
# The confirmer's Forgejo Actions runner for the demo.  It serves only the
# confirmer's repository and runs jobs where it runs itself, without
# containers.  It registers once, with the token the setup step left.
#
# Needs RUNNER_BIN (default forgejo-runner), QMS_CONFIRM_STATE (default
# /confirm) and QMS_FORGEJO_INTERNAL (default http://forgejo:3000).
set -euo pipefail

runner=${RUNNER_BIN:-forgejo-runner}
state=${QMS_CONFIRM_STATE:-/confirm}
forgejo=${QMS_FORGEJO_INTERNAL:-http://forgejo:3000}
home=$state/runner

until [[ -f $state/runner-token ]]; do sleep 2; done
# The runner gives up at once if Forgejo is not up yet.
until python3 -c 'import sys, urllib.request
urllib.request.urlopen(sys.argv[1] + "/api/v1/version", timeout=3)' \
        "$forgejo" 2>/dev/null; do
    sleep 2
done
mkdir -p "$home"
cd "$home"
if [[ ! -f config.yml ]]; then
    "$runner" generate-config > config.yml
fi
if [[ ! -f .runner ]]; then
    "$runner" -c config.yml register --no-interactive \
        --instance "$forgejo" --token "$(cat "$state/runner-token")" \
        --name qms-confirm --labels qms-confirm:host
fi
# Jobs inherit this environment; HOME keeps git and ssh-keygen away from
# anyone's own settings.
exec env HOME="$home" "$runner" -c config.yml daemon
