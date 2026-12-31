#!/usr/bin/env bash
# Restore a Janus PostgreSQL logical backup.
# Usage: restore-postgres.sh <backup.dump> [--force]
# Env: JANUS_DATABASE_URL or JANUS_DATABASE_URL_FILE (or DATABASE_URL)
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "usage: restore-postgres.sh <backup.dump> [--force]" >&2
  exit 2
fi
file="$1"
force="${2:-}"
[[ -f "$file" ]] || { echo "restore-postgres: backup not found: $file" >&2; exit 1; }

if [[ -f "$file.sha256" ]]; then
  (cd "$(dirname "$file")" && sha256sum -c "$(basename "$file").sha256")
fi

url="${JANUS_DATABASE_URL:-${DATABASE_URL:-}}"
if [[ -z "$url" && -n "${JANUS_DATABASE_URL_FILE:-}" && -r "${JANUS_DATABASE_URL_FILE}" ]]; then
  url="$(tr -d '\r\n' < "$JANUS_DATABASE_URL_FILE")"
fi
[[ -n "$url" ]] || { echo "restore-postgres: set JANUS_DATABASE_URL" >&2; exit 2; }
command -v pg_restore >/dev/null 2>&1 || { echo "restore-postgres: pg_restore not found" >&2; exit 1; }

if [[ "$force" != "--force" ]]; then
  echo "restore-postgres: this overwrites objects in the target database; stop Janus servers first and re-run with --force" >&2
  exit 3
fi

pg_restore --clean --if-exists --no-owner --no-privileges --single-transaction --exit-on-error -d "$url" "$file"
echo "restore completed: $file"
echo "Start the Janus server (it runs forward schema migrations automatically), then verify /api/health and /api/audit-logs/verify."