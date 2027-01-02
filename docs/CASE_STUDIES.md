# Reference Scenarios & Case Studies

This document illustrates how Janus CryptoBOM capabilities compose in realistic
operating patterns. The scenarios are **reference workflows** — not customer
testimonials, contractual commitments or measured production outcomes. They are
intended to help teams map capabilities to their own environments, controls and
evidence requirements.

For step-by-step installation and configuration, see
[`QUICKSTART.md`](QUICKSTART.md) and [`GUIDE.md`](GUIDE.md). For the system
blueprint and trust model, see [`ARCHITECTURE.md`](ARCHITECTURE.md) and
[`../SECURITY.md`](../SECURITY.md). An illustrated version of these scenarios is
also available on the [project website](../website/scenarios.html).

## Visual architecture set

The diagrams below are committed as accessible SVGs and shared with the static
project site:

- [`images/diagrams/system-architecture.svg`](images/diagrams/system-architecture.svg) — layered system overview.
- [`images/diagrams/data-flow.svg`](images/diagrams/data-flow.svg) — discovery → CBOM → assessment → planning → execution → verification.
- [`images/diagrams/trust-boundaries.svg`](images/diagrams/trust-boundaries.svg) — external, edge, control-plane, data and endpoint zones.
- [`images/diagrams/discovery-coverage.svg`](images/diagrams/discovery-coverage.svg) — discovery modalities and default modes.
- [`images/diagrams/migration-sequence.svg`](images/diagrams/migration-sequence.svg) — safe migration sequence.
- Scenario sequence diagrams below.

---

## Scenario 1 — Regulated enterprise: fleet PQC migration

**Context:** A platform engineering team is modernizing TLS and key exchange
across a mixed fleet (Linux and Windows servers, plus selected macOS hosts)
while security and GRC need to see readiness, exceptions and evidence without
blocking delivery.

**Illustrative actors:** Platform engineering (migration owner), Security & GRC
(policy and evidence), Janus control plane, canary ring, broad fleet, SIEM/audit
consumers.

![Regulated fleet PQC migration sequence diagram](images/diagrams/case-study-fleet-migration.svg)

**Reference flow:**

1. **Inventory and ownership** — agents and importers (SBOM, Kubernetes, cloud
   templates, PKI/KMS inventory, agentless SSH) populate assets, components and
   findings. Business services, owners and departments are attached through the
   inventory and metadata APIs.
2. **Baseline readiness** — an approved policy profile and framework packs turn
   raw components into findings, quantum-readiness scores and an explainable
   CBOM. Exceptions are explicit, time-bounded and auditable.
3. **Wave planning and gates** — platform engineering creates a migration wave
   with maintenance/blackout windows and change-ticket requirements. Security
   sets approval thresholds (m-of-n) and any separation-of-duties policy.
4. **Canary ring** — active mutation is enabled deliberately. Deterministic
   recipes (where supported) or dry-run previews produce signed commands for a
   small target group; agents back up, patch, validate, reload and probe.
5. **Promotion gates** — rollout rings with coverage and command-failure gates
   decide when later rings are eligible. Agent health, version drift and
   command outcomes remain visible in Fleet Command.
6. **Broad rollout and proof** — signed commands target the remaining fleet.
   Failures roll back automatically and report status. Post-change TLS/hybrid
   probes, audit chain entries, SIEM/webhook events and compliance evidence
   bundles become the evidence trail for security and GRC review.

**What it demonstrates:** tenant-scoped discovery and CBOM, explainable
readiness, approval and change-control composition, staged rollout with
promotion gates, atomic apply/rollback and evidence-grade audit reporting.

**Relevant docs:** [`GUIDE.md`](GUIDE.md), [`ARCHITECTURE.md`](ARCHITECTURE.md),
[`COMPLIANCE_PACKS.md`](COMPLIANCE_PACKS.md),
[`CRISIS_RESPONSE.md`](CRISIS_RESPONSE.md) (containment planning),
[`API_REFERENCE.md`](API_REFERENCE.md).

**Honest boundaries:** deterministic recipes cover supported configuration
surfaces; unsupported transformations remain human-reviewed. macOS agent
packaging and service management are experimental, and full runtime/eBPF depth
remains roadmap work.

---

## Scenario 2 — Cryptographic crisis containment

**Context:** A new algorithm weakness, key-compromise report or regulatory
advisory requires rapid exposure assessment and coordinated containment across
business services — with a clear audit trail and a safe path to release.

**Illustrative actors:** Crisis lead, SOC analysts, Janus crisis planner,
governance gates (role, MFA step-up, window, approvals), endpoint agents,
cases-and-audit.

![Cryptographic crisis containment sequence diagram](images/diagrams/case-study-crisis-response.svg)

**Reference flow:**

1. **Scenario selection** — the crisis lead selects a scenario from the catalog
   and scopes affected business services and criticalities.
2. **Exposure assessment** — the planner maps affected assets, components,
   findings and business-service exposure into a prioritized action plan with
   automatic and manual paths clearly separated.
3. **Authorization** — responses pass role checks, MFA step-up, maintenance or
   blackout window checks, change tickets and any configured approvals.
4. **Containment** — the control plane pushes versioned traffic-block policy
   and deterministic remediation actions through `/api/agent/config` and signed
   commands. Linux agents apply nftables rules, Windows agents PowerShell
   firewall rules, and macOS agents pf anchor rules; all are reversible and
   cleaned up when policy is cleared.
5. **Case and audit** — an SOC case is materialized with tasks, SLA/escalation
   and timeline, while audit events preserve decisions without exposing secrets.
6. **Recovery** — when containment is no longer required, operators release
   blocks and roll back where applicable; evidence and lessons learned remain
   available for post-incident review and drills.

**What it demonstrates:** crisis scenario catalog, exposure assessment,
governed containment, reversible OS firewall enforcement, quarantine, SOC case
continuity and audit evidence.

**Relevant docs:** [`CRISIS_RESPONSE.md`](CRISIS_RESPONSE.md),
[`RUNBOOKS.md`](RUNBOOKS.md), [`INCIDENT_RESPONSE.md`](INCIDENT_RESPONSE.md),
[`GUIDE.md`](GUIDE.md).

**Honest boundaries:** crisis actions are decision support and guarded,
reversible controls. They do not silently mutate unsupported targets and they
require appropriate privileges on endpoints (for example root/CAP_NET_ADMIN for
nftables or pf, administrator for Windows firewall). Firewall actions are not a
substitute for incident response judgment.

---

## Scenario 3 — Compliance evidence and exception governance

**Context:** A GRC team needs to demonstrate framework readiness, manage accepted
risk and keep separation of duties when an exception is requested.

**Illustrative actors:** Finding owner, security reviewer, compliance
administrator, audit pack consumer.

**Reference flow:**

1. **Classify and map** — findings map to framework controls (for example NIST
   PQC, CNSA 2.0, SP 800-57, ISO 27001, SOC 2) through compliance packs and
   posting of evidence bundles.
2. **Request exception** — an operator or finding owner creates a compliance
   exception with rationale and expiry. The request is pending until a distinct
   administrator reviews it; the requester cannot self-approve.
3. **Decide and enforce** — an admin approves or rejects the exception, with
   audit events recorded for both request and decision. Active exceptions are
   applied consistently in live compliance/report paths.
4. **Package evidence** — authorized users download the compliance evidence
   bundle, audit pack or ROPA record; the append-only audit hash chain can be
   verified and exported.
5. **Review readiness** — explainable readiness scores, trends, SLA metrics and
   remediation analytics show whether the risk is actually reducing over time.

**What it demonstrates:** framework mappings, maker-checker approval,
separation of duties, audit evidence retention, reporting and tenant-scoped
data governance.

**Relevant docs:** [`COMPLIANCE_PACKS.md`](COMPLIANCE_PACKS.md),
[`PRIVACY.md`](PRIVACY.md), [`API_REFERENCE.md`](API_REFERENCE.md),
[`GUIDE.md`](GUIDE.md).

---

## Scenario 4 — Developer workflow: CI and pull-request guardrails

**Context:** Developers need early deterministic feedback when a pull request
weakens TLS, introduces legacy ciphers or adds key material — before it reaches
production.

**Illustrative actors:** Developer, Git provider/CI, Janus CI gate, policy/API,
reviewer, audit/evidence store.

![CI pull-request crypto guardrails sequence diagram](images/diagrams/case-study-ci-gate.svg)

**Reference flow:**

1. **Pull request opened** — a developer proposes changes to configuration,
   source, CI or infrastructure code.
2. **Review crypto-relevant changes** — CI runs the composite GitHub Action (or
   another client calls `POST /api/imports/git-diff` / the API gate). Added lines
   are scanned deterministically for weak protocols/ciphers, disabled TLS
   verification, legacy crypto policy, weak key sizes/hashes and private-key
   material; removed lines, comments and sensitive values are not echoed.
3. **Deterministic result** — the gate emits findings, SARIF/CBOM artifacts and
   a pass/fail result against configured thresholds. The API import path returns
   a PR-ready markdown comment body; Git helper endpoints can post comments or
   commit statuses using configured credentials.
4. **Review** — reviewers see actionable findings where they already work.
   Accepted-risk exceptions are explicit and auditable; fixes re-run the check.
5. **Evidence** — results and decisions remain available for trend reporting and
   audit review. The gate fails closed on service/input errors.

**What it demonstrates:** shift-left deterministic checks, Git/PR integration,
SDK/API automation, CI fail-closed behavior and linkage to policy/evidence.

**Relevant docs:** [`SDKS.md`](SDKS.md),
[`API_REFERENCE.md`](API_REFERENCE.md), [`GUIDE.md`](GUIDE.md),
[`PLUGIN_GUIDE.md`](PLUGIN_GUIDE.md).

---

## Using these scenarios responsibly

- Treat diagrams as **illustrative reference workflows**, not promises of
  autonomous remediation or certified compliance.
- Validate prerequisites (roles, step-up MFA, keys/HSM, agent connectivity,
  maintenance windows, endpoint privileges) in a lab before enabling active
  mutation in shared environments.
- Keep human review in the loop for production remediation; start with dry-run
  and narrow canaries.
- Measure your own environment rather than relying on vendor benchmarks: see
  [`BENCHMARKS.md`](BENCHMARKS.md) and the reproducibility scripts in `scripts/`.
