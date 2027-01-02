# Janus CryptoBOM Roadmap

This is a direction-setting product roadmap, not a commitment to dates. Detailed
work is tracked in issues and the repository's internal planning records.

Project site: <https://sean-khorasani.github.io/Janus_CryptoBOM/> ·
Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) ·
Reference scenarios: [docs/CASE_STUDIES.md](docs/CASE_STUDIES.md)

## Current focus — production readiness

- **Identity and access**: SSO (OIDC/SAML), LDAP/SCIM, MFA, real user/group/role
  management and scoped API tokens.
- **Tenancy**: per-tenant policy, notification, LLM and retention settings, with
  department hierarchies and delegated administration.
- **Fleet scale**: server-side pagination/search, heartbeat batching, signed agent
  auto-upgrade rollout and enrollment/mTLS rotation.
- **Operations**: backup/restore tooling, Helm production profile, packaged
  dashboards/alerts, OTLP tracing, retention/archival at scale.
- **Trust**: complete tenant-scoped audit/LLM child resources, external security
  review, signed release provenance and SBOM publication.

## Next — enterprise and SOC workflows

- Case management (queues, SLA/escalation, approvals, comments), ITSM/SIEM/CMDB
  connectors and an automation API/SDK + Terraform provider.
- Migration wave/canary execution with auto-rollback gates and change windows.
- Versioned remediation recipes, deterministic validation and PR authoring for
  source/dependency findings.
- Multi-department admin console, reporting/trends and scheduled executive reports.
- Discovery expansion: Git/CI, container/Kubernetes, cloud KMS/PKI and agentless
  scanning with evidence-grade adapters.

## Longer term — platform maturity

- AST/dataflow-assisted source analysis and field-calibrated detection metrics.
- Multi-region/DR reference architecture and verified 50k-agent scale.
- Complete localization/RTL and accessibility conformance.
- Ecosystem integrations and a documented interoperability/compliance matrix.

## Non-goals

- Patching arbitrary compiled binaries automatically.
- Autonomous remediation without deterministic verification, approval gates and
  rollback.
- Claiming production certification before external review and release evidence
  are complete.