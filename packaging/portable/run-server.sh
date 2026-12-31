#!/usr/bin/env bash
# Janus Server portable launcher.
# Usage: edit janus.env, then ./run.sh   (extra args are passed to the server)
#
# By default the server also serves the bundled dashboard from ./ui (SPA
# history fallback) via JANUS_UI_DIR=ui. Set JANUS_UI_DIR="" in janus.env to
# serve API/gRPC only and host ./ui with another SPA-capable web server.
set -euo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
cd "$here"

ENV_FILE="${JANUS_ENV_FILE:-janus.env}"
if [[ -f "$ENV_FILE" ]]; then
    set -a
    # shellcheck disable=SC1090
    . "./$ENV_FILE"
    set +a
fi

: "${JANUS_HTTP_ADDR:=127.0.0.1:8080}"

# Default to serving the bundled dashboard when JANUS_UI_DIR is not set at
# all (an explicit empty value in janus.env disables built-in UI serving).
if [[ ! -v JANUS_UI_DIR && -d ui ]]; then
    export JANUS_UI_DIR="ui"
fi

if [[ -z "${JANUS_COMMAND_SIGNING_KEY:-}" && -z "${JANUS_COMMAND_SIGNING_KEY_FILE:-}" ]]; then
    echo "ERROR: set JANUS_COMMAND_SIGNING_KEY in $ENV_FILE (openssl rand -hex 32)." >&2
    exit 1
fi

cat <<EOF
Janus starting (HTTP: ${JANUS_HTTP_ADDR}, gRPC: ${JANUS_GRPC_ADDR:-127.0.0.1:9443}).
EOF
if [[ -n "${JANUS_UI_DIR:-}" ]]; then
    echo "Dashboard UI: http://${JANUS_HTTP_ADDR}/ (built-in static SPA from ${JANUS_UI_DIR})."
else
    cat <<EOF
Dashboard UI: not served by the server (JANUS_UI_DIR is empty).
Host ./ui with any SPA-capable static server (for example: npx --yes serve -s ui -l 5173)
and set JANUS_CORS_ORIGIN in $ENV_FILE to that origin.
EOF
fi

exec ./bin/janus-server "$@"
