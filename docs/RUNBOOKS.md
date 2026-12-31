# Janus CryptoBOM Operations Runbooks

Short, actionable procedures for the alerts in
`deploy/observability/prometheus-rules.yml`. Always capture the request
correlation ID (`X-Correlation-ID`) and relevant host UUIDs before changing state.
Incident severity, communication, rollback and postmortem/on-call handoff guidance
lives in [`INCIDENT_RESPONSE.md`](INCIDENT_RESPONSE.md).

| Alert | Runbook |
|---|---|
| `JanusApiDown` | [Janus API down](#janus-api-down) |
| `JanusStalledAgents` | [Stalled or offline agents](#stalled-or-offline-agents) |
| `JanusHighApiLatency` | [High API latency](#high-api-latency) |
| `JanusWebhookFailures` | [Webhook failures](#webhook-failures) |
| `JanusMigrationFailures` | [Migration failures](#migration-failures) |
| `JanusQueueBacklog` | [Queue backlog](#queue-backlog) |
| `JanusIngestLagHigh` | [Ingest lag high](#ingest-lag-high) |
| `JanusAuthFailureSpike` | [Auth failure spike](#auth-failure-spike) |
| `JanusCertificatesExpiredOrExpiring` | [Certificate expiry](#certificate-expiry) |
| `JanusDbPoolSaturation` | [Database pool saturation](#database-pool-saturation) |
| `JanusLlmBudget` | [LLM runaway cost](#llm-runaway-cost) |
| `JanusAuditWriteFailures` | [Audit write failures](#audit-write-failures) |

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

## Queue backlog

`janus_queue_depth` covers `agent_commands` (scan control), `migration_commands`
(signed migration delivery), and `notification_deliveries` (retries).

1. Identify which queue/state is growing in the dashboard and check `/metrics` for DB
   pool saturation and ingest lag.
2. For `agent_commands`/`migration_commands`, confirm agents are connecting (per-agent
   auth/TLS) and that replicas can claim work; queued rows are drained by any replica.
3. For `notification_deliveries`, inspect `/api/notifications/deliveries` for
   `last_error`; failing destinations retry automatically up to 5 attempts. Correct the
   target/credentials or disable the route; a claimed delivery whose worker crashed
   becomes due again after 5 minutes.
4. Never delete queued rows manually without recording the change; use route disable
   or a corrected command instead.

## Auth failure spike

1. Check `janus_auth_failures_total{reason}` to distinguish `login_failed`,
   `invalid_token`, `revoked`, `agent_auth`, and `forbidden`.
2. `login_failed` spikes usually mean credential stuffing: tighten rate limits at the
   edge, verify admin passwords, and review audit logs.
3. `agent_auth` spikes usually mean an agent has an old/revoked credential or clock
   skew outside `JANUS_AGENT_AUTH_WINDOW_SECONDS`: identify the host, confirm enrollment
   state (`janus-server agent list`), and re-enroll or fix time sync.
4. `invalid_token`/`revoked` spikes may come from clients holding sessions invalidated
   by a password change; ask users to log in again.

## Certificate expiry

1. Open the fleet/dashboard certificate inventory and filter certificates that are
   expired or expiring within 30 days.
2. Renew/replace via your PKI or ACME flow, deploy to the endpoint, and re-scan to
   refresh inventory. Treat expired certificates on internet-facing services as
   incidents per organizational policy.

## LLM runaway cost

1. Check `janus_llm_tokens_total` and `/api/llm/usage` by model/status.
2. Confirm `JANUS_LLM_CAPABILITY_MODE`, batch concurrency, and provider budget caps.
   Pause LLM features by disabling the provider configuration if cost is uncontrolled.
3. Audit LLM analysis jobs and provenance for unexpected retry loops or large payloads;
   raise the alert threshold only after confirming expected usage.

## Webhook failures

1. Check `janus_webhook_dispatch_total{outcome}` and
   `janus_webhook_dispatch_duration_seconds`; identify whether failures are `failed`,
   `circuit_open`, or `skipped`. Webhook URLs in logs are redacted to scheme+host.
2. For SIEM webhooks (`/api/webhooks`) and notification routes
   (`/api/notifications/routes`), inspect `/api/notifications/deliveries` for
   `last_error` and confirm secret rotation/HMAC headers on the receiving side.
3. Confirm DNS/SSRF-safe network policy allows the destination and that its TLS
   certificate is valid. The client circuit opens after 5 consecutive failures for
   60 seconds; fix the destination and wait for the cooldown or restart the replica.
4. Audit-log the corrective action; do not disable the route unless alert loss is
   explicitly accepted and recorded.

## Ingest lag high

1. Check `janus_ingest_lag_seconds` and `janus_progress_events_estimate`; identify
   whether all tenants or one tenant/agent stream is lagging.
2. Inspect `janus_queue_depth` for migration/notification backlogs and PostgreSQL
   write latency/locks; a saturated pool also delays telemetry persistence.
3. Confirm agents are not in a reconnect loop (auth failures, TLS errors, 429 host
   heartbeat backpressure). Scale replicas or raise pool limits only after checking
   database capacity, and use retention/archival if progress tables are oversized.

## Database pool saturation

1. Check `janus_db_pool_*` gauges, PostgreSQL `pg_stat_activity` long-running queries,
   `lock` waits, and disk/IO. The default statement timeout is
   `JANUS_DB_STATEMENT_TIMEOUT_MS` (30s).
2. Slow queries in progress are safe to fail after the statement timeout; terminate
   only runaway sessions with a recorded operator reason. Verify schema 53 query
   indexes are applied and run `ANALYZE` on hot tables after large imports.
3. Reduce ingest load (pause non-critical scans), check replica count/pool sizing
   (`JANUS_DB_MAX_CONNS` / `JANUS_DB_MIN_CONNS`), and confirm backup/WAL archiving is
   not saturating the database host.
4. If writes fail, fail over to a healthy PostgreSQL primary per your HA runbook and
   verify `/api/readyz` before returning replicas to service.

## Audit write failures

1. `janus_audit_write_errors_total > 0` means an audit-log append failed (for example
   PostgreSQL unavailable, disk full, or chain advisory-lock timeout). Treat audit
   integrity failures as critical.
2. Check server structured logs for `audit log append failed` with the action and
   error; verify database connectivity and free space, then run
   `GET /api/audit-logs/verify` as admin.
3. If the chain reports `valid:false`, preserve the database for forensics, restore
   the last verified backup, and rotate credentials for accounts active during the
   gap. Do not delete or rewrite audit rows manually.
4. Record the outage window and remediation in the incident postmortem.