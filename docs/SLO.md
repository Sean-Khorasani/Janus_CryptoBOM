# Service Level Objectives and Error Budgets

This document defines operational SLOs for a Janus CryptoBOM + Arremon deployment.
Thresholds are starting points for a medium fleet; tune them from measured production
baselines before committing to them contractually. Metrics are scraped from
`/metrics` (or the dedicated `JANUS_METRICS_ADDR` listener); the shipped Grafana
dashboards are `deploy/observability/grafana-dashboard.json` (Janus and fleet
overview) and `deploy/observability/arremon-dashboard.json` (Arremon edge proxy).
Edge alert rules cover Arremon availability, 5xx ratio, TLS handshake failures,
gateway auth failures, rate limiting, upstream failover and offload backlog.

## Service level indicators and objectives

| Area | SLI (Prometheus expression) | Suggested SLO | Error budget policy |
|---|---|---|---|
| Control-plane availability | `avg_over_time(up{job=~"janus.*"}[30d])` | 99.9% per 30 days | At 50% burn, freeze risky deploys; at 100%, roll back and run incident review |
| API latency | proportion of requests with p95 < 2s via `janus_http_request_duration_seconds_bucket` | 99% < 2s | Investigate DB pool saturation, slow queries, or rate limiting |
| Ingest freshness | `janus_ingest_lag_seconds` | < 300s for 99% of 5m windows | Check agent connectivity/TLS/auth and controller ingestion throughput |
| Agent connectivity | `janus_agents_connected / janus_assets_total` | >= 95% for 15m windows | Follow the stalled-agent runbook; verify controller health |
| Migration success | `rate(janus_migrations_total{state="succeeded"}[1h]) / rate(janus_migrations_total[1h])` | >= 99% of attempted migrations | Stop active rollouts, inspect failed command output/rollback state |
| Notification delivery | `janus_queue_depth{queue="notification_deliveries",state="retrying"}` | < 10 due retries sustained 15m | Verify destination credentials, DNS/TLS, and retry worker health |
| Authentication integrity | `janus_auth_failures_total` rate | baseline + anomaly alert | Investigate credential stuffing vs. stale/revoked agents |
| Crisis action SLA adherence | `1 - (sum(janus_crisis_sla_breached_actions) / clamp_min(sum(janus_crisis_actions{status=~"open|in_progress|blocked"}), 1))` | >= 95% of non-terminal actions within priority SLA (P0/P1/P2/P3 defaults 4/24/72/168h or tenant `case_sla_policies`) | At 50% burn review crisis staffing/approval bottlenecks; at 100% pause non-critical changes and run a crisis readiness review |
| Crisis auto-remediation queue | `sum(janus_crisis_auto_actions_pending_command)` | zero pending auto actions for >= 99% of 5m windows (alert after 15m) | Verify approval/change-window/step-up gates, agent connectivity and command delivery; investigate stuck migrations |
| Crisis plan timeliness | `max(janus_crisis_oldest_open_plan_age_seconds)` | open plan age < 86400s for >= 99% of 30m windows | Review blocked/open actions, verify progress, resolve or explicitly dismiss with rationale |
| Crisis containment hygiene | `sum(janus_crisis_containment_active)` | emergency containment policies reverted or justified within 24h of exposure remediation | Revert containment after verification or record incident justification; audit plan/containment state |

## Error budget mechanics

- Budget = `1 - SLO` over the rolling window (30 days unless noted). Track burn rate
  in the dashboard and alert at 2x and 6x burn in short windows.
- Exhausting a budget pauses non-essential changes to the affected surface until the
  window recovers or the team explicitly accepts the risk with a documented decision.
- Availability and latency budgets apply per deployment (load balancer + replicas +
  PostgreSQL), not per replica; a single unhealthy replica behind a working pool does
  not consume the user-facing budget, but it must still be replaced and investigated.
- Dependency health (PostgreSQL, LLM provider, SMTP/webhook destinations) is tracked
  separately so upstream failures are not misattributed to Janus.

## Review cadence

Review SLO attainment, alert noise, and postmortem actions monthly. Update this file
and the alert rules when thresholds change; keep runbook links aligned with
`docs/RUNBOOKS.md`.