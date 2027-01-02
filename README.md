<div align="center">

# Janus CryptoBOM

**Open-source cryptographic posture management and safe post-quantum migration.**

Discover where cryptography lives. Assess readiness and compliance. Migrate with
signed, reversible commands and proof.

[![CI](https://github.com/Sean-Khorasani/Janus_CryptoBOM/actions/workflows/ci.yml/badge.svg)](https://github.com/Sean-Khorasani/Janus_CryptoBOM/actions/workflows/ci.yml)
[![Security](https://github.com/Sean-Khorasani/Janus_CryptoBOM/actions/workflows/security.yml/badge.svg)](https://github.com/Sean-Khorasani/Janus_CryptoBOM/actions/workflows/security.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-38b26a)](LICENSE)
[![Maturity: Experimental](https://img.shields.io/badge/maturity-experimental-f59e0b)](SUPPORT.md)
[![Website](https://img.shields.io/badge/website-project%20site-34d399)](https://sean-khorasani.github.io/Janus_CryptoBOM/)

[Website](https://sean-khorasani.github.io/Janus_CryptoBOM/) ·
[Architecture](https://sean-khorasani.github.io/Janus_CryptoBOM/architecture.html) ·
[Reference scenarios](https://sean-khorasani.github.io/Janus_CryptoBOM/scenarios.html) ·
[Documentation](https://sean-khorasani.github.io/Janus_CryptoBOM/docs.html) ·
[Press kit](https://sean-khorasani.github.io/Janus_CryptoBOM/press.html)

<img src="docs/images/brand/readme-banner.png" alt="Janus CryptoBOM — cryptographic posture management with signed, reversible remediation" width="100%" />

</div>

> **Maturity:** Janus is under active development. Discovery and most
> orchestration features are marked **Experimental** or **Prototype** in
> [`docs/GUIDE.md`](docs/GUIDE.md); treat output as decision support and keep
> human review in the loop for production remediation. The canonical version
> contract lives in [`VERSION.env`](VERSION.env).

## What it does

- **Discover with provenance:** a Rust agent scans source, binaries,
  dependencies, structured configuration, network/TLS endpoints, Windows
  certificate stores and macOS system/user keychain certificates, plus
  explicitly opted-in runtime/plugins/memory. Agentless SSH checks and API
  imports cover CycloneDX/SPDX SBOMs, Kubernetes, Dockerfiles, container images,
  CloudFormation, Terraform, CI workflows, KMS/HSM, PKI and Git/PR diffs.
- **Inventory and CBOM:** tenant-scoped asset/component/finding inventory with
  CycloneDX 1.6, CSV, SARIF and SIEM/OCSF/CEF exports, async export jobs,
  global search, saved views and scan-to-scan diffs.
- **Posture and compliance:** versioned policy profiles with maker-checker
  proposals, framework packs (NIST PQC, CNSA 2.0, SP 800-57, ISO 27001, SOC 2),
  exceptions with separation of duties, server-authoritative readiness scoring,
  and remediation burn-down/SLA analytics.
- **Safe migration:** deterministic versioned recipes for supported config
  platforms, sandbox simulation, dry-run previews, change windows, m-of-n
  approvals and MFA step-up, HMAC-signed (optionally ML-DSA and HSM-backed)
  commands, atomic apply, validation, reload, post-change TLS probing and
  automatic rollback.
- **Fleet and crisis operations:** agent groups with config inheritance, health
  alerts, quarantine, signed auto-update rollout rings with promotion gates,
  bulk operations, agentless scanning, crisis exposure/action plans and
  reversible OS firewall containment.
- **Enterprise controls:** multi-tenant isolation, departments/delegated admin,
  local/MFA/TOTP, OIDC/SAML SSO, LDAP sync, SCIM, OAuth2 clients, scoped API
  tokens; per-tenant LLM/retention/feature settings, envelope-encrypted secrets,
  legal holds, DSAR export/purge, ROPA, audit hash-chain and tamper verification.
- **Automation and observability:** OpenAPI 3 with keyset pagination, ETags and
  idempotency, Go/Python/TypeScript SDKs, CLI, Terraform provider, Ansible
  collection, GitHub Action CI gate; structured logs, Prometheus metrics, OTLP
  traces, Grafana dashboards, alert rules, SLOs and runbooks.

The dashboard has **fourteen** views: Overview, Crisis Response, CBOM,
Compliance, Cases, Organization, Policy Studio, Migrations, Fleet Command,
Agility, Analytics, Wave Plans, LLM Analysis and Settings & Admin. It ships with
English, Persian (RTL), Simplified Chinese and Spanish localization
(incremental component coverage with English fallback), locale-aware
formatting, keyboard navigation, high-contrast mode and shape-assisted
severity cues.

## Architecture at a glance

![Janus CryptoBOM system architecture diagram](docs/images/diagrams/system-architecture.svg)

- **Rust agent (`agent/`):** passive-by-default discovery, encrypted offline
  queue, adaptive heartbeats, signed migration execution with verification and
  rollback; supports Linux and Windows with experimental macOS keychain/version
  collection.
- **Go control plane (`server/`):** REST API, WebSocket hub, gRPC telemetry and
  command streaming, policy/compliance engine, orchestration/approvals,
  crisis/case workflows, background workers and PostgreSQL persistence.
- **React dashboard (`ui/`):** static SPA served by the server or a fronting
  reverse proxy, with real-time updates and accessible light/dark design.
- **Protobuf contract (`proto/janus.proto`):** agent/server streaming messages.

![Janus CryptoBOM data flow diagram](docs/images/diagrams/data-flow.svg)

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for trust boundaries, data
model, APIs and security architecture, or the
[project architecture page](https://sean-khorasani.github.io/Janus_CryptoBOM/architecture.html)
for the complete diagram set (system, data flow, trust boundaries, discovery
coverage and safe migration sequence).

## Reference workflows

Illustrative sequence diagrams show how capabilities compose for common
operating patterns — not customer claims or measured outcomes. Read the
[case studies](docs/CASE_STUDIES.md) or browse the
[scenario page](https://sean-khorasani.github.io/Janus_CryptoBOM/scenarios.html).

- **Regulated fleet PQC migration** — inventory/CBOM baseline, policy readiness,
  wave planning, canary rings, promotion gates, broad rollout and evidence.
- **Cryptographic crisis containment** — scenario exposure, authorized
  containment, reversible firewall rules, SOC case and audit trail.
- **CI / pull-request guardrails** — diff review, deterministic findings,
  checks/PR comments and auditable decisions.
- **Compliance evidence & exception governance** — framework mapping,
  maker-checker exceptions, audit pack and readiness reporting.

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
installs, agent enrollment, HSM/PKCS#11 setup and first results, or the
[documentation hub](https://sean-khorasani.github.io/Janus_CryptoBOM/docs.html#quickstart).

### Production-style deployment

- Follow the deployment playbooks and environment reference in
  [`docs/GUIDE.md`](docs/GUIDE.md).
- Use the hardened Helm chart in [`deploy/helm/janus`](deploy/helm/janus/README.md)
  or the Arremon TLS/HSM/HA edge example at
  [`examples/janus`](https://github.com/Sean-Khorasani/Arremon/tree/main/examples/janus).
- Keep signing/session/encryption keys in files or a secret manager, enable
  agent mTLS (`JANUS_REQUIRE_TLS`, `JANUS_REQUIRE_MTLS`), and back up
  PostgreSQL with [`scripts/backup-postgres.sh`](scripts/backup-postgres.sh).

## Security model

Active migration is **off by default**. Every mutation requires an
HMAC-authenticated command (optionally with an ML-DSA signature verified
against a pinned fingerprint/certificate chain), and the agent validates config
paths, backs up files, applies atomically, runs health checks and rolls back on
failure. Dashboard access uses JWT sessions with password changes and admin
action revoking active sessions; API tokens are scoped and hashed; OIDC, TOTP
MFA, SCIM and admin-local-user lifecycles are supported. Secrets can be supplied
through `_FILE` variables and are never returned by the API. Tenant admins can
enable per-tenant feature flags, retention policies, legal holds and DSAR
export/purge.

Report vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md).
The trust-boundary diagram and detailed controls are on the
[architecture page](https://sean-khorasani.github.io/Janus_CryptoBOM/architecture.html#trust).

## Screenshots

![Janus Overview dashboard](docs/images/dashboard-overview-dark.png)

More reference views and the visual brand kit are on the
[project website](https://sean-khorasani.github.io/Janus_CryptoBOM/) and in the
[press kit](https://sean-khorasani.github.io/Janus_CryptoBOM/press.html).

## Documentation

| Document | Covers |
|---|---|
| [`docs/QUICKSTART.md`](docs/QUICKSTART.md) | Docker, portable, native install and first scan |
| [`docs/GUIDE.md`](docs/GUIDE.md) | Operator guide, settings, roles, HSM, maturity, observability |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | System design, protocol, data model, security and privacy |
| [`docs/CASE_STUDIES.md`](docs/CASE_STUDIES.md) | Illustrative reference workflows and sequence diagrams |
| [`docs/API_REFERENCE.md`](docs/API_REFERENCE.md) | Endpoint catalog and authentication |
| [`docs/SDKS.md`](docs/SDKS.md) | Official Go, Python and TypeScript/JavaScript API clients (auth, pagination, ETags, idempotency, retries) |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Reproducible benchmark and curated detection-accuracy harness (`make bench`, `make accuracy`) |
| [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md) | Dashboard asset-size budgets (`make web-budgets`) and large-fleet UX notes |
| [`docs/openapi.yaml`](docs/openapi.yaml) | Machine-readable OpenAPI 3.0 specification |
| [`docs/PLUGIN_GUIDE.md`](docs/PLUGIN_GUIDE.md) | Writing agent discovery plugins |
| [`docs/ENTERPRISE.md`](docs/ENTERPRISE.md) | Multi-department and SOC operating guidance |
| [`docs/COMPLIANCE_PACKS.md`](docs/COMPLIANCE_PACKS.md) | Framework mappings, evidence bundles and exceptions |
| [`docs/CRISIS_RESPONSE.md`](docs/CRISIS_RESPONSE.md) | Crisis scenarios, exposure, containment and drills |
| [`docs/PRIVACY.md`](docs/PRIVACY.md) | Data governance, DSAR, redaction and residency |
| [`docs/RUNBOOKS.md`](docs/RUNBOOKS.md) | Alert runbooks and incident response |
| [`docs/SLO.md`](docs/SLO.md) | Suggested SLIs/SLOs and error-budget policy |
| [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) | Common startup, auth, agent, migration and build issues |
| [`docs/ACCESSIBILITY.md`](docs/ACCESSIBILITY.md) | Accessibility approach and current limitations |
| [`docs/BRAND.md`](docs/BRAND.md) | Brand palette, logo usage, diagrams and social preview |
| [`ROADMAP.md`](ROADMAP.md) | Public roadmap and themes |
| [`SECURITY.md`](SECURITY.md) / [`SUPPORT.md`](SUPPORT.md) | Vulnerability reporting and support policy |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Development and contribution workflow |

## Contributing and license

Contribution guidance is in [`CONTRIBUTING.md`](CONTRIBUTING.md), with
governance in [`GOVERNANCE.md`](GOVERNANCE.md) and maintainers in
[`MAINTAINERS.md`](MAINTAINERS.md). Janus CryptoBOM is distributed under the
Apache License 2.0; see [`LICENSE`](LICENSE), [`NOTICE`](NOTICE) and
[`TRADEMARKS.md`](TRADEMARKS.md).
