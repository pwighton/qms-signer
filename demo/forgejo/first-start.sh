#!/bin/sh
# Prepares Forgejo for the demo, then runs it.
#
# In the container (the rootless image) it replaces the entrypoint: it runs
# the image's own setup, which writes app.ini from the FORGEJO__* variables,
# then the steps below, then `forgejo web`.  In native mode it is called the
# same way with FORGEJO_BIN, FORGEJO_CONFIG and FORGEJO_WORK set.
#
# Steps, each skipped if already done:
#   - migrate the database;
#   - create the site admin $QMS_ADMIN_USER;
#   - add Keycloak as the login source "keycloak".
set -eu

bin=${FORGEJO_BIN:-/usr/local/bin/forgejo}
config=${FORGEJO_CONFIG:-${GITEA_APP_INI:-}}
work=${FORGEJO_WORK:-}

if [ -x /usr/local/bin/docker-setup.sh ] && [ -z "${FORGEJO_BIN:-}" ]; then
    /usr/local/bin/docker-setup.sh
fi

forgejo() {
    if [ -n "$work" ]; then
        "$bin" -c "$config" -w "$work" "$@"
    else
        "$bin" -c "$config" "$@"
    fi
}

forgejo migrate

if ! forgejo admin user list --admin | awk 'NR > 1 {print $2}' \
        | grep -qx "$QMS_ADMIN_USER"; then
    forgejo admin user create --admin --username "$QMS_ADMIN_USER" \
        --password "$QMS_ADMIN_PASSWORD" \
        --email "$QMS_ADMIN_USER@demo.localhost" --must-change-password=false
fi

if ! forgejo admin auth list | awk 'NR > 1 {print $2}' | grep -qx keycloak
then
    forgejo admin auth add-oauth --name keycloak \
        --provider openidConnect --key forgejo \
        --secret "$QMS_FORGEJO_CLIENT_SECRET" \
        --auto-discover-url "$QMS_KEYCLOAK_DISCOVERY" \
        --scopes openid --scopes profile --scopes email
fi

if [ -n "$work" ]; then
    exec "$bin" -c "$config" -w "$work" web
fi
exec "$bin" -c "$config" web
