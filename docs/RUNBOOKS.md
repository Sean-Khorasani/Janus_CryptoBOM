# Janus CryptoBOM Operations Runbooks

Short, actionable procedures for the alerts in
`deploy/observability/prometheus-rules.yml`. Always capture the request
correlation ID (`X-Correlation-ID`) and relevant host UUIDs before changing state.

## Janus API down

1. Check `/api/health` on each replica directly and through the edge proxy.
2. Verify PostgreSQL connectivity and disk space; check server logs for
   `connect postgres`, `ensure schema`, or HSM initialization errors.
3. Confirm TLS certificate/key/CA files are readable and not expired.
4. If a replica is unhealthy, remove it from the load-balancer pool and restart it;
   schema migrations run automatically under an advisory lock.

## Stalled or offline agents

1. Identify the host in Fleet Command and check `last_seen`, agent version, and
   diagnostics (`GET /api/agent/diagnostics?host_uuid=...`).
2. Confirm network reachability to the HTTP and gRPC controller endpoints and that
   `controller_endpoint`/`http_controller_endpoint` match the deployment.
3. Check agent logs (structured JSON on stderr) for auth failures (401), TLS
   verification errors, or `sync deferred` (queued telemetry will drain on reconnect).
4. Validate clock skew relative to the replay window and that the agent `host-id`
   matches any per-agent enrollment binding.

## High API latency

1. Check database pool saturation, long-running queries, and lock waits in PostgreSQL.
2. Review `/metrics` for request latency, rate limiting, and webhook dispatch duration.
3. Confirm the dashboard is not loading unbounded lists; check index migrations applied.
4. Scale replicas and verify the edge proxy/load balancer health checks.

## Audit chain integrity

1. Run `GET /api/audit-logs/verify` as admin; any `valid:false` means rows were edited,
   deleted, inserted, or reordered.
2. Restore the audit table from the latest verified backup and compare checksums.
3. Audit logs are append-only and must never be deleted by retention jobs; confirm the
   retention worker only removes telemetry/progress/diagnostic rows.

## Migration failures

1. Inspect the command in Migrations (`last_error`, `output`) and the agent diagnostics.
2. Confirm the command targeted the correct host UUID, service, config path under
   `allowed_config_roots`, and expected file checksum.
3. The agent automatically restores the backup on validation/reload failure; verify the
   config file equals the backup before re-enqueueing a corrected command.
4. If command delivery is stuck, check `migration_transactions.delivery_status` and
   restart/reconnect the agent stream; queued commands are delivered by any replica.

## Backup and restore drill

1. Run `scripts/backup-postgres.sh /secure/backups` and verify the `.sha256` file.
2. On a disposable PostgreSQL instance run `scripts/restore-postgres.sh <dump> --force`.
3. Start a Janus server against the restored database, verify `/api/health`, log in, and
   check assets/findings counts and audit verification.