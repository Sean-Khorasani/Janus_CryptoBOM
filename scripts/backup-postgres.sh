#!/usr/bin/env bash
# Logical PostgreSQL backup for Janus CryptoBOM with checksum and optional retention.
# Usage: backup-postgres.sh [OUTPUT_DIR]
# Env: JANUS_DATABASE_URL or JANUS_DATABASE_URL_FILE (or DATABASE_URL)
set -euo pipefail

out_dir="${1:-./backups}"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$out_dir"
umask 077

url="${JANUS_DATABASE_URL:-${DATABASE_URL:-}}"
if [[ -z "$url" && -n "${JANUS_DATABASE_URL_FILE:-}" && -r "${JANUS_DATABASE_URL_FILE}" ]]; then
  url="$(tr -d '\r\n' < "$JANUS_DATABASE_URL_FILE")"
fi
if [[ -z "$url" ]]; then
  echo "backup-postgres: set JANUS_DATABASE_URL, JANUS_DATABASE_URL_FILE or DATABASE_URL" >&2
  exit 2
fi

if ! command -v pg_dump >/dev/null 2>&1; then
  echo "backup-postgres: pg_dump not found (install PostgreSQL client)" >&2
  exit 1
fi

file="$out_dir/janus-$stamp.dump"
pg_dump --format=custom --no-owner --no-privileges --file "$file" "$url"
sha256sum "$file" > "$file.sha256"
chmod 600 "$file" "$file.sha256"
echo "backup written: $file"
echo "checksum: $(cat "$file.sha256")"

keep="${JANUS_BACKUP_KEEP_DAYS:-0}"
if [[ "$keep" =~ ^[0-9]+$ ]] && [[ "$keep" -gt 0 ]]; then
  find "$out_dir" -maxdepth 1 -type f -name 'janus-*.dump*' -mtime "+$keep" -delete
  echo "pruned backups older than $keep day(s)"
fi