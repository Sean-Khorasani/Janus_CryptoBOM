# Privacy Notes

Janus CryptoBOM is self-hosted software. The project does not operate a hosted
service, analytics SDK, crash reporter, or phone-home telemetry channel in the
server, agent, or dashboard.

## Data handled by the software

- **Fleet and cryptographic inventory:** operator-supplied agent telemetry,
  hostnames, operating-system metadata, discovered components/algorithms,
  findings, policy results, migration commands, and audit logs are stored in the
  operator's PostgreSQL database (server) and encrypted SQLite cache (agent).
- **Authentication data:** local-user password hashes (bcrypt), TOTP secrets,
  API-token SHA-256 hashes, OIDC identity claims, session JWTs, and login audit
  entries are stored by the operator's server. OIDC client secrets and integration
  webhook/notification secrets are masked in API responses; operators must
  protect the database with access controls, encryption at rest and backups.
- **Dashboard state:** the browser stores the session token in `localStorage` and
  keeps transient UI preferences locally. No third-party scripts or trackers are
  loaded by the bundled dashboard.
- **Outbound integrations:** LLM provider requests, SIEM/notification webhooks,
  OIDC discovery/token/JWKS calls, SMTP and other configured channels send only
  the data required for that feature to endpoints the operator configures. They
  are disabled unless explicitly configured.

## Operator responsibilities

The operator deploying Janus is the data controller for its deployment. Provide
notices and lawful basis for any employee/endpoint monitoring, configure
retention policies appropriate to the jurisdiction, restrict admin/audit access,
secure backups, and handle data-subject/access/deletion requests. Retention
policies can purge expired telemetry/progress/diagnostics per tenant while audit
logs remain append-only; operators can export inventory/compliance/audit data via
the documented APIs and remove a deployment's data with their database/backup
lifecycle.

Tenant admins can handle tenant-scoped data-subject/access and erasure requests
with `GET /api/tenant/data-export` (a JSON bundle with secret hashes/keys
stripped and raw telemetry payload blobs summarized) and `DELETE /api/tenant/data`
with explicit `confirm=<tenant_id>` (blocked for the `default` tenant and while
the tenant's `legal_hold` setting is enabled, which also blocks scheduled and
manual retention purges). The purge
removes operational tenant data in one transaction while retaining the tenant
tombstone (`status="purged"`) and the append-only audit trail, including
`TENANT_DATA_EXPORT`/`TENANT_DATA_PURGE` records. Tenants can be temporarily
archived (`POST /api/tenant/archive`, audited) to suspend normal API and login
access without deleting data, then restored (`POST /api/tenant/restore`) or
purged while preserving DSAR export access.

## LLM and evidence snippets

Optional LLM analysis may send bounded redacted source/evidence snippets and
finding metadata to the configured provider. Prompt templates and redaction run
before transmission; do not enable LLM analysis for data that may not leave the
operator's jurisdiction or provider boundary.

## Redaction controls

- **LLM evidence DLP** (`server/internal/llm/dlp.go`): outbound evidence JSON
  and prompt dry-run text are sanitized before provider calls and previews.
  Private-key PEM blocks, Bearer tokens, API-key formats (OpenAI/Stripe
  `sk-`, AWS access and temporary key IDs, GitHub classic/PAT tokens, Slack
  tokens, Janus `jn_` API tokens), JWT-shaped tokens, secret/PII key-value
  pairs (passwords/passphrases, secrets, tokens, access/refresh tokens, API
  keys, client secrets, credentials, cookies/session IDs), email addresses and
  sensitive JSON object keys are replaced with `[REDACTED*]` markers while
  preserving valid JSON structure and benign metadata.
- **Agent diagnostic bundles** (`server/internal/httpapi/fleet_health.go`):
  `GET /api/agents/{id}/diagnostics/bundle` redacts diagnostics logs for
  Bearer tokens, credential/secret key-value pairs, basic-auth URL credentials,
  private-key PEM blocks, `sk-` keys, GitHub/Slack/AWS/Janus tokens, JWTs and
  email addresses with `<redacted>`, `<redacted-private-key>` and
  `<redacted-email>` markers. Responses include only the redacted log text and
  a `diagnostics_redactions` count; the count is audited without raw values.
- **Corpus tests** (`TestSanitizeEvidenceRedactsSecretsAndPII`,
  `TestSanitizeTextRedactionCorpus`,
  `TestSanitizeEvidenceNestedSensitiveKeysCorpus`,
  `TestRedactDiagnosticTextPatterns`, `TestRedactDiagnosticTextCorpus`) cover
  representative credential/PII patterns and assert benign identifiers survive.
- Redaction is best-effort defense-in-depth, not a guarantee: obfuscated or
  encoded secrets, binary blobs, and data already persisted in findings,
  telemetry or audit records remain the operator's responsibility. Minimize or
  avoid placing secrets in free-text metadata and restrict access/exports.

For security reports, follow [`SECURITY.md`](../SECURITY.md). For commercial or
regulatory questions, consult qualified counsel; the project documentation is
not legal advice.