# Janus CryptoBOM

[![CI](https://github.com/Sean-Khorasani/Janus_CryptoBOM/actions/workflows/ci.yml/badge.svg)](https://github.com/Sean-Khorasani/Janus_CryptoBOM/actions/workflows/ci.yml)
[![Security](https://github.com/Sean-Khorasani/Janus_CryptoBOM/actions/workflows/security.yml/badge.svg)](https://github.com/Sean-Khorasani/Janus_CryptoBOM/actions/workflows/security.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-38b26a)](LICENSE)
[![Maturity: Experimental](https://img.shields.io/badge/maturity-experimental-f59e0b)](SUPPORT.md)

Janus CryptoBOM is an open-source cryptographic posture management and migration
control plane. It discovers cryptographic use across fleet assets, builds a
Cryptographic Bill of Materials (CBOM), evaluates post-quantum readiness and
compliance, and supports signed, reversible migration workflows.

> **Maturity:** Janus is under active development. Discovery and most
> orchestration features are marked **Experimental** or **Prototype** in
> [`docs/GUIDE.md`](docs/GUIDE.md); treat output as decision support and keep
> human review in the loop for production remediation. The canonical version
> contract lives in [`VERSION.env`](VERSION.env).

![Janus Overview dashboard](docs/images/dashboard-overview-dark.png)

## What it does

- **Discovery:** a Rust agent scans source, binaries, dependencies, structured
  configuration files, network/TLS endpoints, Windows certificate stores,
  macOS system/user keychain certificates and OS version metadata, and
  (explicitly opted-in) process memory, with `.janusignore` and inline
  suppression support.
- **Inventory and CBOM:** tenant-scoped asset/component/finding inventory with
  CycloneDX, CSV, SARIF and SIEM exports, async export jobs, global search and
  scan-to-scan diffs.
- **Posture and compliance:** policy evaluation, framework packs (NIST PQC,
  CNSA 2.0, SP 800-57, ISO 27001, SOC 2), exceptions with approval workflow,
  server-authoritative readiness scoring, and remediation burn-down/SLA
  analytics.
- **Safe migration:** HMAC-signed (optionally ML-DSA and HSM-backed) migration
  commands with dry-run planning, sandbox simulation, approval controls,
  atomic apply, validation, reload and rollback.
- **Operations:** React dashboard with real-time WebSocket updates, RBAC,
  local/MFA/OIDC/SCIM identity, durable webhooks and notifications, per-tenant
  reporting and retention/DSAR controls, and optional LLM-assisted analysis
  with quotas and human review.
- **Observability:** structured logs, Prometheus metrics with trace exemplars,
  OTLP trace export, Grafana dashboards and alert rules in
  [`deploy/observability/`](deploy/observability/), and SLO/runbook references
  in [`docs/SLO.md`](docs/SLO.md) and [`docs/RUNBOOKS.md`](docs/RUNBOOKS.md).

The dashboard has eleven tabs: Overview, CBOM, Compliance, Policy Studio,
Migrations, Fleet Command, Agility, Analytics, Wave Plans, LLM Analysis and
Settings & Admin.

## Quick start

### Docker Compose (evaluation)

```bash
export JANUS_COMMAND_SIGNING_KEY=$(openssl rand -hex 32)
export JANUS_ADMIN_PASSWORD='choose-a-strong-password'
docker compose up -d --build
```

Open <http://localhost:8080> and sign in as `admin` with the password above.
The compose stack starts PostgreSQL, the server/dashboard, and a passive sample
agent. There are **no default credentials**: without `JANUS_ADMIN_PASSWORD`
(or operator/viewer equivalents) login is disabled by design. The compose
stack is for local evaluation; use TLS/mTLS and file-backed secrets for any
shared or production deployment.

See [`docs/QUICKSTART.md`](docs/QUICKSTART.md) for portable bundles, native
installs, agent enrollment, HSM/PKCS#11 setup and first results.

### Production-style deployment

- Follow the deployment playbooks and environment reference in
  [`docs/GUIDE.md`](docs/GUIDE.md).
- Use the hardened Helm chart in [`deploy/helm/janus`](deploy/helm/janus/README.md)
  or the Arremon TLS/HSM/HA edge example at
  [`examples/janus`](https://github.com/Sean-Khorasani/Arremon/tree/main/examples/janus).
- Keep signing/session/encryption keys in files or a secret manager, enable
  agent mTLS (`JANUS_REQUIRE_TLS`, `JANUS_REQUIRE_MTLS`), and back up
  PostgreSQL with [`scripts/backup-postgres.sh`](scripts/backup-postgres.sh).

## Architecture

- **Rust agent (`agent/`):** passive-by-default discovery and signed migration
  execution with an encrypted offline queue, adaptive heartbeats and update
  verification.
- **Go control plane (`server/`):** REST API and WebSocket hub, gRPC telemetry
  and command streaming, policy/compliance engine, PostgreSQL persistence with
  versioned migrations, and background workers.
- **React dashboard (`ui/`):** static SPA served by the server or a fronting
  reverse proxy.
- **Protobuf contract (`proto/janus.proto`):** agent/server streaming messages.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for trust boundaries, data
model, APIs and the security architecture, and
[`docs/API_REFERENCE.md`](docs/API_REFERENCE.md) / [`docs/openapi.yaml`](docs/openapi.yaml)
for the HTTP API.

## Security model

Active migration is **off by default**. Every mutation requires an
HMAC-authenticated command (optionally with an ML-DSA signature verified
against a pinned fingerprint), and the agent validates config paths, backs up
files, applies atomically, runs health checks and rolls back on failure.
Dashboard access uses JWT sessions with password changes and admin action
revoking active sessions; API tokens are scoped and hashed; OIDC, TOTP MFA,
SCIM and admin-local-user lifecycles are supported. Secrets can be supplied
through `_FILE` variables and are never returned by the API. Tenant admins can
enable per-tenant feature flags, retention policies, legal holds and DSAR
export/purge.

Report vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md).

## Documentation

| Document | Covers |
|---|---|
| [`docs/QUICKSTART.md`](docs/QUICKSTART.md) | Docker, portable, native install and first scan |
| [`docs/GUIDE.md`](docs/GUIDE.md) | Operator guide, settings, roles, HSM, maturity, observability |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | System design, protocol, data model, security and privacy |
| [`docs/API_REFERENCE.md`](docs/API_REFERENCE.md) | Endpoint catalog and authentication |
| [`docs/SDKS.md`](docs/SDKS.md) | Official Go, Python and TypeScript/JavaScript API clients (auth, pagination, ETags, idempotency, retries) |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Reproducible benchmark and curated detection-accuracy harness (`make bench`, `make accuracy`) |
| [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md) | Dashboard asset-size budgets (`make web-budgets`) and large-fleet UX notes |
| [`docs/openapi.yaml`](docs/openapi.yaml) | Machine-readable OpenAPI 3.0 specification |
| [`docs/PLUGIN_GUIDE.md`](docs/PLUGIN_GUIDE.md) | Writing agent discovery plugins |
| [`docs/ENTERPRISE.md`](docs/ENTERPRISE.md) | Multi-department and SOC operating guidance |
| [`docs/COMPLIANCE_PACKS.md`](docs/COMPLIANCE_PACKS.md) | Framework mappings, evidence bundles and exceptions |
| [`docs/RUNBOOKS.md`](docs/RUNBOOKS.md) | Alert runbooks and incident response |
| [`docs/SLO.md`](docs/SLO.md) | Suggested SLIs/SLOs and error-budget policy |
| [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) | Common startup, auth, agent, migration and build issues |
| [`docs/ACCESSIBILITY.md`](docs/ACCESSIBILITY.md) | Accessibility approach and current limitations |
| [`ROADMAP.md`](ROADMAP.md) | Public roadmap and themes |
| [`SECURITY.md`](SECURITY.md) / [`SUPPORT.md`](SUPPORT.md) | Vulnerability reporting and support policy |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Development and contribution workflow |

## Contributing and license

Contribution guidance is in [`CONTRIBUTING.md`](CONTRIBUTING.md), with
governance in [`GOVERNANCE.md`](GOVERNANCE.md) and maintainers in
[`MAINTAINERS.md`](MAINTAINERS.md). Janus CryptoBOM is distributed under the
Apache License 2.0; see [`LICENSE`](LICENSE), [`NOTICE`](NOTICE) and
[`TRADEMARKS.md`](TRADEMARKS.md).
