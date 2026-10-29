#!/usr/bin/env bash
# Forgejo for native mode: writes app.ini, then runs the same first-start
# script as the container.
set -euo pipefail
source "$(dirname "$0")/env.sh"

work=$QMS_NATIVE_STATE/forgejo
mkdir -p "$work/custom/conf" "$work/data" "$work/log"
secrets=$work/secrets.env
if [[ ! -f $secrets ]]; then
    umask 077
    {
        echo "SECRET_KEY=$("$FORGEJO_BIN" generate secret SECRET_KEY)"
        echo "INTERNAL_TOKEN=$("$FORGEJO_BIN" generate secret INTERNAL_TOKEN)"
        echo "JWT_SECRET=$("$FORGEJO_BIN" generate secret JWT_SECRET)"
    } > "$secrets"
fi
source "$secrets"

cat > "$work/custom/conf/app.ini" <<EOF
APP_NAME = Demo QMS
RUN_USER = $(id -un)
RUN_MODE = prod
WORK_PATH = $work

[server]
PROTOCOL = http
HTTP_ADDR = 127.0.0.1
HTTP_PORT = $QMS_PORT_FORGEJO
DOMAIN = localhost
ROOT_URL = $QMS_FORGEJO_URL/
DISABLE_SSH = true
START_SSH_SERVER = false
LFS_START_SERVER = false
OFFLINE_MODE = true
APP_DATA_PATH = $work/data

[database]
DB_TYPE = sqlite3
PATH = $work/data/forgejo.db

[repository]
ROOT = $work/repos
DEFAULT_BRANCH = main

[security]
INSTALL_LOCK = true
SECRET_KEY = $SECRET_KEY
INTERNAL_TOKEN = $INTERNAL_TOKEN

[oauth2]
ENABLED = true
JWT_SECRET = $JWT_SECRET

[oauth2_client]
ENABLE_AUTO_REGISTRATION = true
USERNAME = preferred_username
ACCOUNT_LINKING = auto

[service]
ENABLE_BASIC_AUTHENTICATION = true
DISABLE_REGISTRATION = false
ALLOW_ONLY_EXTERNAL_REGISTRATION = true

[webhook]
ALLOWED_HOST_LIST = loopback

[mailer]
ENABLED = false

[session]
PROVIDER = file

[log]
MODE = file
LEVEL = Info
ROOT_PATH = $work/log

[actions]
ENABLED = false

[packages]
ENABLED = false
EOF

# Forgejo reads the login source's discovery document when it starts.
for _ in $(seq 180); do
    curl -sf "$QMS_KEYCLOAK_DISCOVERY" -o /dev/null && break
    sleep 1
done

export FORGEJO_CONFIG=$work/custom/conf/app.ini FORGEJO_WORK=$work
exec sh "$QMS_REPO/demo/forgejo/first-start.sh"
