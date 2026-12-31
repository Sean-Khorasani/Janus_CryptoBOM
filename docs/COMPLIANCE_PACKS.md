# Compliance Framework Packs and Evidence Bundles

Janus CryptoBOM maps its policy findings to common cryptographic-governance
frameworks as **decision-support evidence aids**. These mappings do not certify
an organization; validate scope, sampling, compensating controls, and evidence
retention with your auditor.

## Available packs (`GET /api/compliance/frameworks`)

| Framework | Version | Sample controls | Janus evidence sources |
|---|---|---|---|
| NIST PQC Transition (FIPS 203/204/205) | 2026.1 | inventory, key establishment, signatures | latest per-host CBOM, scan timestamps, policy ruleset version, migration wave records |
| NSA CNSA 2.0 | 2026.1 | algorithm suite, transport cryptography | CNSA rule findings, observed TLS versions/cipher suites, approved exceptions |
| NIST SP 800-57 | rev5 | key strength, key/certificate lifecycle | algorithm inventory with key sizes, `janus_certificates_tracked` metrics, scan history |
| ISO/IEC 27001:2022 | 2022 | A.8.24 use of cryptography, A.8.9 configuration management | CBOM inventory, TLS observations, waiver register, migration/config findings |
| SOC 2 (TSC) | 2017 | CC6.1 cryptographic safeguards, CC7.1 detection/monitoring | CBOM inventory, policy version history, exception approvals, audit-chain verification |

Each control declares the policy-rule prefixes it evaluates and the evidence
required. The live assessment reports:

- `status`: `pass` (no effective open findings), `fail` (open findings not
  covered by an active exception), or `gap` (no managed-asset scan evidence in
  the tenant — never reported as a false pass);
- `open_findings` and `suppressed_by_exception`;
- `evidence_gaps` describing missing scan evidence, open remediation, or
  reliance on waivers needing compensating-control documentation.

## Evidence bundle (`GET /api/compliance/evidence`)

Returns a tenant-scoped JSON bundle with generation timestamp, active policy
profile version, posture overview, framework control results, exception
register entries (including pending/rejected/expired state), and the audit-chain
verification result. Store the bundle with your compliance records and re-run
after material fleet changes; it reflects the latest scan inventory, not a
historical snapshot.

## Exception approval workflow

1. An operator or admin requests an exception (`POST /api/compliance/exceptions`
   with `rule_id`, `reason`, optional `asset_ref` and `ttl_hours`). Requests are
   stored as `pending` and do not suppress findings.
2. An **admin other than the requester** approves
   (`POST /api/compliance/exceptions/{id}/approve`) or rejects
   (`.../reject`). Separation of duties is enforced server-side and audited.
3. Approved exceptions are `active` until `expires_at` (UTC) or until revoked
   (`DELETE /api/compliance/exceptions/{id}`). Expired/revoked/rejected
   exceptions never suppress findings.
4. The generated compliance report HTML lists effective exceptions alongside the
   suppressed-finding assessment.

All exception state lives in PostgreSQL (tenant-scoped, schema migration 46),
so replicas see approvals/revocations immediately. The dashboard exposes the
same workflow under **Compliance → Compliance Exceptions & Risk Acceptance**.