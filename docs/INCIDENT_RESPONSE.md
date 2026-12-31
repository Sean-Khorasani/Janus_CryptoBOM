# Incident Response, Rollback and Postmortem Guide

Alert-specific procedures live in [`RUNBOOKS.md`](RUNBOOKS.md); SLOs and error
budgets live in [`SLO.md`](SLO.md). Capture request correlation IDs, host UUIDs,
audit-log timestamps, and the exact binaries/image digests before changing state.

## Severity matrix

| Severity | Examples | Response target | Communication |
|---|---|---|---|
| SEV1 | Control plane down for all tenants, audit-log tampering/write failure, data loss/corruption, exposed secret or active credential compromise | Immediate page; incident commander assigned; freeze non-essential changes | Notify security/tenant owners immediately; status update at least every 30 minutes |
| SEV2 | One tenant/region unavailable, failed migrations with partial rollout, stalled agents above SLO, database pool exhaustion | Page on-call; investigate within 15 minutes | Update affected tenant contacts and internal stakeholders every 60 minutes |
| SEV3 | Elevated latency/webhook failures/queue backlog within error budget burn, single agent offline | Business-hours ticket or on-call follow-up | Daily summary and ticket updates |
| SEV4 | Cosmetic/documentation/feature issues with no security or availability impact | Normal backlog triage | Standard issue tracking |

## Incident workflow

1. **Declare and contain** — record start time, severity, affected tenants/hosts,
   observed alert names/SLO burn, and the current hypothesis in the incident channel.
   Prefer disabling a failing integration route or draining one replica over broad
   destructive actions.
2. **Preserve evidence** — snapshot logs, `/metrics`, audit-log verification output,
   and PostgreSQL state before remediation where safe. Never delete audit rows or
   rewrite them to "fix" a chain.
3. **Rollback checklist**
   - Application: redeploy the last known-good Janus server/UI/agent image or binary
     (release artifacts include SHA-256 sums and provenance attestations).
   - Configuration: restore the previous policy/config version or use the agent
     config rollback path (clearing remote config restores local TOML); agents keep
     per-command backups for active migrations.
   - Database: schema migrations are additive/forward-only; restore the latest
     verified backup with `scripts/restore-postgres.sh` to a disposable instance
     first, verify `/api/health` + audit verification, then cut over.
   - Tenant action: disable compromised local users/API tokens/OIDC config and
     revoke sessions; rotate command-signing, JWT, OIDC client, webhook and LLM keys.
4. **Recover and verify** — confirm `/api/livez`, `/api/readyz`, alert resolution,
   audit chain verification, telemetry ingest, and a representative tenant workflow
   (login, policy read, finding read/update). Record recovery time and residual risk.
5. **Close** — assign follow-up actions with owners/dates in the issue tracker and
   complete a postmortem within 5 business days for SEV1/SEV2.

## Postmortem template

```markdown
# Incident <YYYY-MM-DD>-<n>: <short title>

- Severity: SEV<n>
- Duration: <start UTC> to <end UTC>
- Affected tenants/hosts:
- Author / reviewers:
- Detection: <alert name / reporter / SLO burn>

## Summary
<What happened, in plain language.>

## Impact
<Customers/tenants, data, security, SLO/error-budget impact.>

## Timeline (UTC)
| Time | Event |
|---|---|
|  |  |

## Root cause and contributing factors
<Technical cause and process/visibility factors. Avoid blame.>

## What went well / what was difficult
- 

## Action items
| Action | Owner | Due | Tracking issue |
|---|---|---|---|
|  |  |  |  |

## Evidence and links
- Dashboards/alerts:
- Logs/metrics/audit query:
- Backup restore or rollback verification:
```

## On-call handoff checklist

- Current open incidents/severity, customer communications sent, and pending actions.
- Recent deploys/schema migrations and known risk windows (backups, certificate
  renewals, agent rollouts).
- Alert noise/silences in effect (with expiry), capacity/DB headroom, and expiring
  certificates or credentials.
- Unverified backup/restore or failover drills scheduled, plus contacts for
  PostgreSQL/edge/IdP/HSM escalation.
- Confirm the next on-call has access to dashboards, logs, secrets manager, and the
  deployment/rollback tooling before signing off.

## Drill log template

```markdown
- Date/operator:
- Drill: backup restore | replica failover | agent rollback | key rotation
- Result: pass/fail, RTO observed, RPO/data-loss observed
- Evidence location:
- Follow-up actions:
```