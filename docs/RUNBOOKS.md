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
| `ArremonDown` | [Arremon edge down](#arremon-edge-down) |
| `ArremonHigh5xxRate` | [Arremon high error rate](#arremon-high-error-rate) |
| `ArremonTlsHandshakeFailures` | [Arremon TLS handshake failures](#arremon-tls-handshake-failures) |
| `ArremonAuthFailureSpike` | [Arremon auth failure spike](#arremon-auth-failure-spike) |
| `ArremonRateLimitedSpike` | [Arremon rate limiting](#arremon-rate-limiting) |
| `ArremonUpstreamFailures` | [Arremon upstream health](#arremon-upstream-health) |
| `ArremonOffloadBacklog` | [Arremon offload backlog](#arremon-offload-backlog) |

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

## Arremon edge down

1. Check `up{job="arremon"}` and scrape the edge `metrics_path`/health endpoint
   directly on each node; verify the process is running and the listener/worker
   ports are bound.
2. Inspect Arremon error logs and the admin socket (`arremon stats`,
   `arremon status <site>`); check whether sites are paused/draining or whether
   `reload` failed validation and left an outdated config.
3. If using a multi-node edge reference, fail traffic to the healthy node and
   confirm Janus `/api/health` remains reachable through the edge. Restart the
   failed node, re-run `arremon -t` on its config, and restore it to the pool.
4. For TLS termination failures, verify `tls_cert`/`tls_key`/client CA/CRL files
   are readable and not expired; see [Certificate expiry](#certificate-expiry).

## Arremon high error rate

1. Break down `arremon_requests_5xx_total` by `server_name` and correlate with
   `arremon_proxy_upstream_failures_total`, `arremon_proxy_upstream_retries_total`,
   and upstream 5xx counters on the Arremon dashboard.
2. Confirm upstream backend health and capacity with Janus `/api/readyz` and
   PostgreSQL health; fail over or scale if a Janus replica is unhealthy.
3. Check `arremon_site_state` for paused/draining sites and whether a recent
   config reload changed routes. Capture the failing request IDs from logs.
4. Roll back the config/upstream change if the error rate started after a deploy,
   and keep the affected upstream ejected only while investigating root cause.

## Arremon TLS handshake failures

1. Check `arremon_tls_handshake_failures_total` by site and the
   `tls_handshake_failure`/`tls_cert_reload` core audit events (when
   `core_audit 1` is enabled).
2. Verify the certificate chain, expiry, SNI names, TLS policy/version, client CA
   and CRL are valid; a certificate change triggers auto-reload within the
   certificate mtime poll window and is audited as `tls_cert_reload`.
3. Distinguish misconfigured clients/old TLS versions from scanning by checking
   client IPs and user agents in logs; block persistent scanners at the firewall
   or gateway rate limits rather than weakening TLS policy.
4. After certificate renewal, confirm handshakes succeed and the failure rate
   returns to baseline.

## Arremon auth failure spike

1. Check `arremon_auth_failures_total{reason}` for API-key vs signature failure
   codes (`missing_api_key`, `invalid_api_key`, `missing_signature`,
   `invalid_signature`, `unknown_signing_key`, `stale_timestamp`,
   `replay_detected`) and review throttled `auth_failure` core audit records.
2. Verify API keys/signing keys and `signing_max_skew` configuration; `stale_timestamp`
   spikes often indicate clock skew between the client and edge, while
   `unknown_signing_key` indicates a rotated/removed key id.
3. For credential-stuffing patterns, rotate exposed keys and add per-IP/API-key
   `rate_limit` rules or upstream firewalling. Never log or paste raw key material.
4. Confirm legitimate clients recover and audit records no longer show failures.

## Arremon rate limiting

1. Check which `rate_limit` scope (`ip`, `api_key`, `client`) is rejecting traffic
   and whether the limit/window matches the client contract; compare with
   `arremon_route_rate_limited_total` for route-specific limits.
2. Correlate with traffic spikes, retry storms, or scanner activity in access logs.
   Fix client backoff (honor `Retry-After`/`X-RateLimit-*` headers) before lifting
   limits.
3. If the limit is too low for legitimate traffic, tune the site config and reload
   zero-downtime; otherwise block abusive clients at the firewall or gateway.
4. Watch for offload/backend saturation causing queueing that clients misread as
   throttling; see [Arremon offload backlog](#arremon-offload-backlog).

## Arremon upstream health

1. Check `arremon_proxy_upstream_failures_total`, `arremon_proxy_upstream_retries_total`,
   and `arremon_proxy_upstream_5xx_total` by site; confirm which upstream targets
   are failing active/passive health checks or being ejected by `proxy_passive_failures`.
2. Verify upstream processes (Janus replicas, app servers) are listening and healthy;
   inspect `health_check_path`, `proxy_passive_cooldown`, and `lb_policy` settings.
3. If one target is bad, drain/remove it or restore it; verify failover retries only
   idempotent requests and that non-idempotent POSTs are not replayed.
4. Audit recent config changes (`admin_command` core audit) and confirm recovered
   targets rejoin after cooldown.

## Arremon offload backlog

1. Inspect `arremon_offload_queue_depth` and `arremon_offload_jobs_total`; sustained
   depth indicates blocking module async hooks or TLS handshake offload saturated.
2. Review module logs/errors for slow hooks and raise `offload_threads` only after
   checking CPU headroom; `module_timeout`/per-module timeouts bound hook duration.
3. Confirm TLS external-key/HSM operations and module async features are healthy;
   disable a misbehaving module or route changes and reload safely.
4. Verify queue depth returns near zero and request latency recovers.

## Crisis containment active

Alert: `JanusCrisisContainmentActive`.

1. Identify the tenant and plan with `janus_crisis_containment_active{tenant} > 0`;
   inspect the Crisis Response tab or `GET /api/crisis/plans` for the plan's
   `containment_policy_version`, `previous_policy_version`, actor and time.
2. Inspect `GET /api/crisis/plans/{id}/traffic-blocks` when active traffic
   blocking is intended: `effective:true` confirms rules are merged into the
   agent policy (`traffic_policy_version`); verify agents can apply them
   (`nft` + root/CAP_NET_ADMIN on Linux, elevated PowerShell on Windows, root + PF enabled/anchor reference on macOS) and
   check agent logs for `active traffic blocking update failed`. Clearing rules
   or reverting/resolving the plan removes the firewall table/group on the next
   config poll; a stuck marker next to the agent cache can be removed after
   manually confirming the `inet janus_crisis` table / firewall group is gone.
3. Confirm the emergency policy profile (`crisis-<plan_id>`) denies the intended
   algorithms/parameters and that agents are enforcing it (local containment
   findings, command target/diff refusals). Check notification deliveries for
   the containment event.
4. Remove or remediate the triggering exposure, verify actions, then revert
   containment explicitly (`POST /api/crisis/plans/{id}/containment/revert`).
   Revert refuses if the active policy changed externally; coordinate before
   overriding a newer policy decision.
5. Confirm `janus_crisis_containment_active` returns to 0 and audit records show
   `CRISIS_CONTAINMENT_ACTIVATE`/`CRISIS_CONTAINMENT_REVERT`.

## Crisis auto actions pending

Alert: `JanusCrisisAutoActionsPending`.

1. Find tenants/plans with `janus_crisis_auto_actions_pending_command{tenant} > 0`
   and inspect actions marked `auto` with no `command_id`.
2. Check whether actions are waiting on approval, maintenance/blackout window,
   change-ticket policy, step-up or agent quarantine. Execute auto actions from
   the Crisis Response tab or `POST /api/crisis/plans/{id}/execute` after gates
   are satisfied, or resolve the blocking reason.
3. Verify the command is enqueued and progress is reflected; confirm the metric
   drops and the plan verification loop closes the action.

## Crisis actions blocked

Alert: `JanusCrisisBlockedActions`.

1. Inspect blocked crisis actions (`status=blocked`) in the tenant plan; read
   `last_error` and the linked migration command state/output.
2. Resolve agent/validation/reload failures (agent logs, diagnostics bundle,
   config checksum drift), then re-execute or update the action status.
3. If the finding was closed through an alternate path, run Verify progress so
   the action closes; otherwise create/assign SOC cases for manual steps and
   track to completion.

## Crisis critical services

Alert: `JanusCrisisCriticalServices`.

1. Review non-resolved crisis plans and their critical business services
   (`janus_crisis_critical_business_services{tenant}`); confirm prioritization,
   owners and top P0/P1 actions in the Crisis Response tab.
2. Ensure auto actions are executing or assigned, manual actions have SOC
   cases, and responders were notified; escalate per incident process.
3. Track containment/remediation to plan resolution; verify the metric returns
   to 0 when plans resolve.

## Crisis stale open plan

Alert: `JanusCrisisStaleOpenPlan`.

1. Identify the oldest active/mitigating plan (`janus_crisis_oldest_open_plan_age_seconds`)
   and review blocked/open actions, pending approvals, migration failures and
   containment state.
2. Run Verify progress to refresh action/command state and close remediated
   findings; dismiss false-positive actions with rationale or escalate blocked
   work to owners.
3. Resolve the plan when all actions are done/dismissed (auto-close on verify)
   or explicitly resolve it with audit trail; confirm the age metric clears.

### Crisis action SLA breached

Alert: `JanusCrisisSLABreached`.

1. Identify tenants with `janus_crisis_sla_breached_actions{tenant=...} > 0` and
   open the affected crisis plans; compare `sla_due_at`/`sla_hours` with the
   action status (done/dismissed actions are excluded from the breach count).
2. Prioritize P0/critical then P1/high actions, confirm owners/cases or linked
   commands, and resolve blockers (approvals, change windows, failed commands
   or external ITSM tickets).
3. Run Verify progress or advance linked cases; confirm actions close and the
   SLA breached gauge returns to zero. Review tenant `case_sla_policies`
   resolution hours if defaults do not match incident policy.