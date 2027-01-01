# Enterprise Deployment Handbook (Reference Architecture)

This handbook describes how to deploy and operate Janus CryptoBOM in a large,
multi-department organization. It distinguishes **available today** from
**roadmap capabilities** so architecture and procurement decisions are grounded in
the current implementation.

## 1. Reference topology

```
                        ┌────────────────────────────────────┐
                        │  Arremon edge (TLS / HSM / WAF)    │
  IT / SOC / auditors ─▶│  SPA + /api round-robin pool        │
                        └───────────────┬────────────────────┘
                                        │
              ┌─────────────────────────┴─────────────────────────┐
              ▼                                                   ▼
   ┌──────────────────────┐                           ┌──────────────────────┐
   │ Janus replica A      │                           │ Janus replica B      │
   │ HTTP + gRPC          │                           │ HTTP + gRPC          │
   └──────────┬───────────┘                           └──────────┬───────────┘
              └─────────────────────────┬─────────────────────────┘
                                        ▼
                        ┌────────────────────────────────────┐
                        │ PostgreSQL 16 (HA/backup/PITR)      │
                        └────────────────────────────────────┘
                                        ▲
                     agents (Linux systemd / Windows service)
                     outbound gRPC + HTTP (mTLS in production)
```

- **Edge:** Arremon terminates TLS, serves the SPA, proxies `/api` and WebSockets,
  optionally using PKCS#11/HSM keys, WAF/Coraza, rate limits, and ACME. Keep agent
  gRPC ports behind TLS/mTLS (or an L4 load balancer with TLS termination).
- **Control plane:** two or more Janus replicas share PostgreSQL, command/JWT
  keys, WebSocket tickets, migration delivery state, and cross-replica event
  fan-out (PostgreSQL NOTIFY). Use `/api/livez` for liveness and `/api/readyz`
  (or `/api/health`) for readiness.
- **Data plane:** PostgreSQL with automated backups (`scripts/backup-postgres.sh`
  / `scripts/restore-postgres.sh`), point-in-time recovery for production, and
  monitoring of connections/locks/disk growth.

## 2. Multi-department and tenant model

**Available now:** row-level tenant isolation for assets, findings, components,
migrations, reports, tenant-scoped finding detail/status/comments/assignment
routes, per-agent tenant assignment at enrollment, tenant-scoped WebSocket
events, tenant-scoped SIEM webhooks, tenant notification routes with persisted
delivery retries, and tenant administration API (`/api/tenants`, admin-only).

**Modeling recommendation:** map each department or subsidiary to a tenant and
enroll its agents with `janus-server agent enroll --host-uuid <uuid> --tenant
<department>`. Use one login per role/tenant until per-user identity management
lands.

**Roadmap (not yet available):** org/division hierarchy, delegated tenant admins,
tenant-scoped policy/LLM settings, SSO/SCIM/MFA,
custom roles, and API service accounts. Until those ship, keep shared
configuration changes under change control and scope who can authenticate as
`operator`/`admin`.

## 3. RBAC baseline (current)

| Capability | Viewer | Operator | Admin |
|---|---|---|---|
| Dashboards, inventory, findings, exports | Yes | Yes | Yes |
| Finding triage/comments/assignment | No | Yes | Yes |
| Policy authoring/activation, fleet config/profiles | No | Yes | Yes |
| Webhooks, retention, compliance exceptions | No | Yes | Yes |
| Migrations enqueue, waves, agility exercise, LLM analyze | No | Yes | Yes |
| LLM test connection, tenant CRUD, audit verification/listing | No | No | Yes |
| Agent enrollment/revocation | CLI/DB admin | CLI/DB admin | CLI/DB admin |

## 4. SOC integration pattern

**Available now:** finding severity/status/assignment/comments/timeline, JSONL
SIEM export (`/api/export/siem`), outbound webhooks with retry/circuit breaker,
Slack/SMTP/PagerDuty notifications via environment configuration, audit log hash
chain verification.

**Recommended operating flow:** ingest SIEM export or webhooks into the SOC
platform, use assigned owner/due date for SLA tracking, record risk acceptance
through compliance exceptions, and require change approval before enqueuing active
migrations. Keep agents passive unless active mode is explicitly approved.

**Roadmap:** case queues, SLA escalation automation, multi-step approvals,
Jira/ServiceNow sync, Splunk/Sentinel/QRadar/Elastic connectors, per-tenant
notification routing, and OCSF/CEF event schemas.

## 5. High availability, backup and disaster recovery

- Run at least two Janus replicas behind the edge pool; both share PostgreSQL.
- Back up PostgreSQL on a schedule with `scripts/backup-postgres.sh`; retain
  checksums and test `scripts/restore-postgres.sh <dump> --force` on a disposable
  instance at least quarterly. Target RPO/RTO must be set by the organization and
  verified with restore drills.
- Rotate `JANUS_COMMAND_SIGNING_KEY`, JWT secret, database credentials, admin
  passwords, LLM keys, and HSM PINs according to policy. Prefer `*_FILE` variants
  or external secret managers over process environment variables.
- Monitor `/metrics` and the alert rules in
  `deploy/observability/prometheus-rules.yml` (Janus and Arremon alert groups);
  dashboards are `deploy/observability/grafana-dashboard.json` and
  `deploy/observability/arremon-dashboard.json`; follow [`RUNBOOKS.md`](RUNBOOKS.md).

## 6. Sizing and performance

Sizing depends on agent count, scan frequency, repository size, and retention.
Start with 2 vCPU / 2–4 GiB per Janus replica plus a PostgreSQL instance sized
for the telemetry/audit retention window; scale replicas horizontally and
partition/archive large telemetry tables. Enable the migration 42 query indexes
and measure with synthetic agent load before production rollout. Publish
measured capacity results for your own hardware; do not rely on unverified
target numbers.

## 7. Compliance and audit mapping

- **Audit evidence:** audit logs are hash-chained and verifiable via
  `GET /api/audit-logs/verify` (admin); failed appends increment
  `janus_audit_write_errors_total` and trigger the `JanusAuditWriteFailures` alert
  with structured error logging; export with `/api/export/audit?format=csv`.
- **Policy profiles:** NIST PQC 2026.1 and CNSA 2.0 profiles are built in; custom
  profiles are supported via the Policy Studio/API. Framework mapping packs
  (NIST PQC, CNSA 2.0, SP 800-57, ISO 27001, SOC 2) and tenant evidence bundles
  are exposed at `/api/compliance/frameworks` and `/api/compliance/evidence`
  (decision-support mappings; validate with your auditor).
- **Compliance exceptions:** tenant-scoped request→admin approval workflow with
  separation of duties (requester cannot decide their own), optional expiry,
  revocation, and audit logging; active exceptions suppress findings in reports and
  framework evidence until expiry. Wire exceptions into the reporting workflow and
  document compensating controls.
- **Standards alignment:** CycloneDX 1.6 CBOM exports, SARIF 2.1.0 findings,
  OpenAPI 3.0 API specification, framework mapping packs + evidence bundle (see
  [`COMPLIANCE_PACKS.md`](COMPLIANCE_PACKS.md)), and explicit capability
  maturity/experimental labels in [GUIDE.md](GUIDE.md) §9.

## 8. Upgrade and rollback checklist

1. Take a PostgreSQL backup and verify checksum.
2. Read release notes/schema migration changes.
3. Roll one replica at a time; verify `/api/livez`, `/api/readyz`, login, and
   agent reconnects.
4. For agent upgrades, validate signature verification and staged rollout
   (currently package-manager/bundle based; signed self-update rollout is on the
   roadmap).
5. Keep the previous binary/package available for rollback; schema migrations are
   forward-applied and require a restore for full downgrade unless documented.