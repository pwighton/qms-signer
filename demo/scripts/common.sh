# Sourced by the scripts in this folder.  QMS_DEMO says which demo they
# act on: compose (the default) or native (demo/native, with the same
# QMS_NATIVE_PORT_OFFSET as its services, if any).

scripts=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
demo=$(cd "$scripts/.." && pwd)
repo=$(cd "$demo/.." && pwd)
mode=${QMS_DEMO:-compose}

case $mode in
    compose|native) ;;
    *) echo "QMS_DEMO must be compose or native, not $mode" >&2; exit 2 ;;
esac

compose() {
    docker compose -f "$demo/docker-compose.yml" "$@"
}

# Runs `python -m demo.tamper` where the site administrator's password is
# set: a one-off container of the setup service, or the native environment.
tamper() {
    if [ "$mode" = compose ]; then
        compose run --rm --no-deps -T setup python -m demo.tamper "$@"
    else
        (source "$demo/native/env.sh" && cd "$repo" &&
         .venv/bin/python -m demo.tamper "$@")
    fi
}
