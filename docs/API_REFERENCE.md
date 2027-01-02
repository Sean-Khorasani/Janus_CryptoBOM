# Janus CryptoBOM — API Reference (DOC-002)

The complete HTTP/REST + WebSocket contract for the control plane
(`server/internal/httpapi`). The gRPC agent contract is separate — see
`proto/janus.proto` and [ARCHITECTURE.md §2](ARCHITECTURE.md).

- Base URL: the HTTP server (`JANUS_HTTP_ADDR`, default `127.0.0.1:8080`).
- Content type: JSON in and out unless noted (exports stream CSV / SARIF / JSON-lines).
- This file tracks the route registrations in `server/internal/httpapi/server.go`.
- A machine-readable **OpenAPI 3.0** spec is maintained alongside this doc at
  [`openapi.yaml`](openapi.yaml) (OPS-005) — import it into Swagger UI / Postman / codegen.

### API versioning, idempotency and optimistic concurrency conventions

- **Version prefix alias.** Canonical routes stay under `/api/...` (documented
  paths in `openapi.yaml`). Requests prefixed with `/api/v1/...` are rewritten
  to `/api/...` before authentication, tenant-status, RBAC (`ScopeEnforce`) and
  idempotency middleware run, so authorization, public-route rules and
  idempotency fingerprints behave identically. `/api/v1` requests include a
  `Link: </api/...>; rel="canonical"` response header. All `/api` and `/api/v1`
  responses carry `X-Janus-API-Version` (currently `1`, from `version.APIVersion`).
  `/api` is not deprecated and there is no scheduled sunset.
- **`Idempotency-Key` (mutation deduplication).** Send an optional
  `Idempotency-Key: <1-128 visible ASCII characters, no spaces>` header on
  non-GET `/api/...` requests (excluding `/api/auth/...` credential endpoints
  and `/api/ws`). Reservations are persisted per tenant in `idempotency_keys`
  (migration 111, 24h TTL) keyed by SHA-256 of the key and bound to the HTTP
  method, canonical path and request-body SHA-256:
  - First request reserves the key and runs the handler. Non-`5xx` responses
    are cached (`status`, body, content type).
  - Identical retry after completion returns the original status/body with
    `Idempotent-Replay: true` (and without re-executing the mutation or its audit).
  - Identical request while still executing returns `409`
    `{code:"idempotency_request_in_progress"}` with `Retry-After: 1`.
  - Same key with a different body, method or path returns `422`
    `{code:"idempotency_key_reused"}` without executing.
  - `5xx` responses, panics and `text/event-stream` responses release the
    reservation so retries can execute again. Invalid key format returns `400`
    `{code:"invalid_idempotency_key"}`.
  - Current authentication, tenant status and RBAC checks always run **before**
    any replay (middleware sits inside `ScopeEnforce`), so revoking a user's
    permissions prevents replaying previously cached privileged responses.
  - Keys are purged on tenant purge (not part of DSAR export).
- **ETag / `If-None-Match` / `If-Match` on SOC cases.** Case JSON responses
  (`GET /api/cases` items, `GET`/`POST`/`PUT /api/cases/{case_id}`) include an
  opaque `etag` string and `ETag` header (RFC 7232 quoted strong tag derived
  from the case's mutable state and `updated_at`). `GET
  /api/cases/{case_id}` honors `If-None-Match` (`304` empty body with `ETag`
  when matching, including `W/` weak tags). `PUT` and `DELETE` on
  `/api/cases/{case_id}` optionally accept `If-Match` (`*`, one tag or a
  comma-separated list): a non-matching value returns `412`
  `{code:"precondition_failed"}` with the current `ETag` header and leaves the
  case unchanged. Omitting `If-Match` keeps last-write-wins behavior.
- **Official API SDKs.** First-party Go (`server/pkg/janusclient`), Python
  (`sdk/python/janus_sdk.py`, stdlib-only) and TypeScript/JavaScript
  (`sdk/typescript/janus_sdk.mjs` + `janus_sdk.d.ts`, fetch-only) clients wrap
  login/API-token/step-up auth, offset and keyset cursor pagination,
  `Idempotency-Key` mutation dedup, `ETag`/`If-Match`/`If-None-Match` case
  concurrency and `X-Janus-Step-Up` / `X-Janus-Approval-Status` migration
  handling with typed errors and bounded retries. See [SDKS.md](SDKS.md) for
  usage examples and behavior guarantees.

## Authentication

Janus issues an **HS256 JWT** (signed with `JANUS_JWT_SECRET`, which defaults to
`JANUS_COMMAND_SIGNING_KEY`). Obtain one, then send it as a Bearer token.

```bash
# 1. Log in (no auth required)
curl -s -X POST http://localhost:8080/api/auth/login \
  -H 'content-type: application/json' \
  -d '{"username":"admin","password":"<password>"}'
# -> {"token":"<jwt>","role":"admin"}

# 2. Call an authenticated endpoint
curl -s http://localhost:8080/api/overview -H "Authorization: Bearer <jwt>"
```

For `/api/ws`, first `POST /api/ws/ticket` (with the normal `Authorization: Bearer` header) to
obtain a short-lived, single-use ticket, then connect to `/api/ws?ticket=<ticket>`. The session
JWT is never placed in the URL (where it would leak into proxy/access logs and browser history).
Token lifetime is `JANUS_JWT_TTL` (default 24h). Changing your password via
`/api/auth/change-password` invalidates tokens issued before the change.

### Roles

The **Role** column below is the *enforced* minimum (`RequireRole`):

- *(blank)* — any authenticated user.
- `op/admin` — `operator` or `admin`.
- `admin` — admin only.
- `public` - no auth (`/api/health`, `/api/livez`, `/api/readyz`, `/api/auth/login`, `/api/agent/enroll`, `/metrics`). `/api/agent/enroll` is rate limited and requires a valid one-time enrollment token in the body; `/metrics` additionally requires `Authorization: Bearer <JANUS_METRICS_TOKEN>` when that env var is set.
- `agent` — per-agent HMAC token, not a JWT (see below).

> **Note:** state-changing admin routes — policy authoring/activation, fleet config &
> profiles, webhooks, retention, and finding comments/assignment — require `operator`/`admin`
> (REM-1 / FEAT-ROLE-COVERAGE); their read (GET) paths stay open to any authenticated user.
> Finding-status triage (`PUT /api/findings/{id}/status`) requires `operator`/`admin`;
> the actor is derived from the session JWT and status values are canonical
> `open | accepted_risk | false_positive | remediated`.

### Agent authentication

`/api/agent/config`, `/api/agent/config-ack`, `/api/agent/scan-command`, `/api/agent/command-ack`,
`POST /api/agent/heartbeat` and `POST /api/agent/diagnostics` require the header
`X-Janus-Agent-Token: HMAC-SHA256(JANUS_COMMAND_SIGNING_KEY, host_uuid)` with a
`?host_uuid=` query param. When the server runs `JANUS_AGENT_AUTH_MODE=per-agent` (WP-029 P1),
these endpoints instead require per-agent headers `X-Janus-Agent-Id`, `X-Janus-Agent-Ts`, and
`X-Janus-Agent-Auth` = `HMAC(agent_key, agent_id\nMETHOD\nPATH\nts)` from an active, enrolled
agent within the freshness window. Agent requests must include `?host_uuid=` matching the
credential/body; the per-agent credential must be bound to that host_uuid.

In `per-agent` mode the same identity also guards the gRPC telemetry channel
(`RegisterAgent`/`StreamTelemetry`/`ReportMigrationStatus`): each RPC carries
`janus-agent-id`, `janus-agent-ts`, and `janus-agent-auth` metadata, where the token is
`HMAC(agent_key, agent_id\nGRPC\njanus.telemetry\nts)`. A server interceptor rejects calls
from unknown, revoked, or stale-timestamped agents with `Unauthenticated`. Agents are
issued credentials with `janus-server agent enroll`, or exchanged from a
one-time token via `POST /api/agent/enroll` (see Agent ingest). Tokens are issued
with `janus-server agent token create` (scope: tenant/label/host/TTL, hash stored
only); the agent persists the returned `agent_id`/`agent_key` to its credentials
file. Token reuse, expiry, revocation, and host mismatch are rejected.

`POST /api/agent/enroll` (public, rate limited) body:
`{"enrollment_token":"...","host_uuid":"...","label":"optional"}`. On success it
returns `201 {"agent_id","agent_key","host_uuid","tenant_id","key_mode"}` and
records an `AGENT_ENROLLED` audit entry; invalid tokens return `401`.

### Multi-tenancy (WP-020)

Every login belongs to a **tenant** (set via `JANUS_<ROLE>_TENANT`, default `default`),
carried in the JWT `tenant` claim. The server scopes **all** reads (overview, assets,
findings, components, migrations, exports, reports, per-host and per-scan routes) to the
caller's tenant, rejects migration enqueue against a host outside the caller's tenant, and
filters WebSocket events so a client only sees its tenant's activity. A tenant is purely
additive: the `default` tenant is transparent, so single-tenant deployments behave exactly as
before. Agents are bound to a tenant at enrollment (`janus-server agent enroll --tenant <id>`,
or a tenant-scoped one-time enrollment token), which stamps the tenant onto the asset on
first registration. Tenant-scoped reads and child routes include assets, findings,
finding comments/assignment/timeline/status, agents, reports, migrations, SLA metrics,
LLM jobs/verdicts/provenance/suggestions/batches, SIEM webhooks, notification routes,
compliance exceptions and evidence bundles, fleet config/profiles/mappings,
retention policies, audit-log listing/export, and policy profile/activation/audit
records; cross-tenant IDs return 404. Tenant-scoped config endpoints:
`/api/fleet/config`, `/api/fleet/profiles`, `/api/fleet/profiles/mapping`, `/api/retention`.

## Conventions

- **Correlation ID** — every response carries `X-Correlation-ID` (echoed from a valid
  inbound `X-Correlation-ID`/`X-Request-ID`, else generated). It appears in server logs;
  quote it when reporting issues.
- **Error shape** — 4xx: `{"error":"<message>"}`. 5xx: `{"error":"internal server
  error","correlation_id":"<id>"}` (detail is logged server-side, never returned).
- **Common status codes** — `200` ok, `201` created, `204` no content, `400` bad request,
  `401` unauthenticated/expired, `403` insufficient role, `404` not found, `409`
  conflict (including idempotency/window conflicts), `412` precondition failed
  (`If-Match`), `413` request body too large, `422` validation (or idempotency key
  reuse), `429` rate-limited or concurrency-limited (with `Retry-After`), `500`
  internal, `503` draining, policy lookup failure or LLM-disabled.
- **Pagination** — list endpoints accept `?limit=&offset=&search=&sort=&order=` and return
  `X-Total-Count`; default-ordered asset/finding lists also emit `X-Next-Cursor` for
  keyset cursor pagination.
- **Rate limits, body and in-flight concurrency limits** —
  `/api/auth/login` and `/api/auth/change-password` are throttled to 20/min/IP and
  global per-client-IP REST requests are limited by `JANUS_API_RATE_LIMIT_PER_MIN`
  (default 600/min). JSON request bodies are capped at 8 MiB (`bodyLimit`
  middleware, except `/api/ws`): handlers delegating decode errors to `writeError`
  return `413 {"error":"request body exceeds maximum size","code":"request_body_too_large"}`
  on `http.MaxBytesError` instead of `500`. After JWT/token auth and inside global
  body limits, a concurrency guard caps simultaneous in-flight HTTP requests per
  tenant (`JANUS_TENANT_MAX_INFLIGHT`, default 256) and per user within a tenant
  (`JANUS_USER_MAX_INFLIGHT`, default 64). Over-limit requests fail fast (never
  queue) with `429` and `Retry-After: 1` plus `code:tenant_concurrency_limit` or
  `code:user_concurrency_limit`; `0` disables a limit. Limits are enforced per
  server replica/process (with N replicas behind a load balancer, cluster-wide
  in-flight capacity scales with N and per-replica traffic distribution).
  `/api/ws` long-lived WebSocket connections are exempt, slots are released on
  handler return and on panic unwind, and 429 responses are counted by
  `janus_http_requests_total`.
- **CORS** — restricted to `JANUS_CORS_ORIGIN`.

---

## Auth & session

| Method | Path | Role | Purpose |
|---|---|---|---|
| POST | `/api/auth/login` | public | `{username,password,totp_code?}` → `{token,role}`; `401` on bad creds/MFA; local users lock for 15 min after 5 failed attempts (`429` + `Retry-After`) |
| POST | `/api/auth/change-password` | — | `{current_password,new_password}` (new ≥12 chars, ≠ current) → `204`; invalidates the user's prior tokens (env and local users) |
| GET | `/api/auth/memberships` | — | list the caller's primary tenant plus additional tenant memberships available for switching (`tenant_id`, `role`, `primary`, `current`; array with `X-Total-Count`; non-local/env/API-token sessions see only their current token scope) |
| POST | `/api/auth/switch-tenant` | — | `{tenant_id}` for a local-user JWT session (API tokens and env sessions rejected `403`); verifies active local account, primary tenant or explicit membership role, and non-archived target tenant, mints a fresh JWT scoped to that tenant/role, audits `TENANT_SWITCH`; returns `{token,role,username,tenant_id}`, `400` invalid body, `403` not allowed |
| POST | `/api/auth/mfa/enroll` | — | local user only: generate a TOTP secret + `otpauth_uri` (not active until verified; `409` if already enabled) |
| POST | `/api/auth/mfa/verify` | — | `{password,code}` → enable TOTP MFA (`200`); audit-logged `MFA_ENABLED` |
| POST | `/api/auth/mfa/disable` | - | `{password,code?}` → disable TOTP MFA (`200`; code required when enabled); audit-logged `MFA_DISABLED` |
| POST | `/api/auth/step-up` | local session with MFA | `{password,code}` → short-lived `su_` step-up token `{step_up_token, expires_at, ttl_seconds}` bound to caller username/tenant (`JANUS_STEP_UP_TTL`, default 5m, clamped 1–15m); requires local account with TOTP MFA enabled (`403` `code:mfa_required` otherwise); `401`/lockout counting on bad password/code; audits `STEP_UP_GRANTED`/`STEP_UP_FAILED`; API-token sessions rejected `403`. Pass as `X-Janus-Step-Up` on privileged actions; missing/invalid/expired returns `403` `{code:"step_up_required"}` |
| GET | `/api/auth/oidc/login?tenant=` | public | starts tenant OIDC authorization-code + PKCE flow (302 to IdP; rate limited; 404 if tenant has no enabled config) |
| GET | `/api/auth/oidc/callback` | public | exchanges one-time state/code, verifies ID token via JWKS/issuer/audience/nonce, JIT-provisions a local user, applies group/role mapping + allowed-domain check, returns `{token,role,username,tenant_id}` |

**OIDC single sign-on.** Admins configure a tenant-scoped OIDC provider via
`GET/PUT/DELETE /api/admin/oidc-config` (`issuer_url`, `client_id`, `client_secret`,
`redirect_url`, `scopes`, `allowed_domains`, `group_claim`, `admin_group`,
`operator_group`, `default_role`). The client secret is masked in every GET/PUT
response; echoing the masked value preserves it. Discovery, token and JWKS requests
go through the SSRF-safe client and validate endpoint URLs. The login flow uses
authorization-code + PKCE (S256), single-use hashed state and nonce in PostgreSQL,
and accepts RS/PS/ES/EdDSA ID tokens verified against the provider JWKS with
issuer, audience, expiry and nonce checks. First login JIT-provisions a local user
(`!sso` password placeholder so password login is impossible); subsequent logins
refresh role and email. Group/role claims map to `admin`/`operator`/`viewer`, and
optional allowed email domains are enforced. SCIM 2.0 user/group provisioning is
available under `/scim/v2` (see below); LDAP/AD login and directory sync are
available via `/api/auth/ldap/login` and `/api/admin/ldap-config`.

**Service-account API tokens.** Admins create tenant-scoped `jn_…` tokens with
`POST /api/admin/api-tokens`; only the SHA-256 hash and a display prefix are stored,
and the plaintext is returned once. Present a token as `Authorization: Bearer jn_…`
on any route that accepts a JWT; the token's role and tenant scope the request
(`viewer`/`operator`/`admin`), or `permission_group_id` scopes it to that
tenant permission group's live permissions. Revoke with `DELETE /api/admin/api-tokens?id=…`.
Rotate an active token with `POST /api/admin/api-tokens/{token_id}/rotate`: hash
and prefix are replaced in place (name/role/tenant/expiry/permission group
preserved), the new plaintext is returned once, the previous token stops
authenticating immediately, `IAM_API_TOKEN_ROTATE` is audited, and
revoked/expired/cross-tenant tokens return `404`. Expired or revoked tokens
return `401`. API-token actors cannot manage their own password or MFA
(`/api/auth/change-password`, `/api/auth/mfa/*`).

## Fleet & inventory (read)

| Method | Path | Role | Purpose / response |
|---|---|---|---|
| GET | `/api/health` | public | `{status,api_version,...}`; `status:"draining"` during shutdown |
| GET | `/api/overview` | — | fleet counts, readiness-v2 score + formula/config/breakdown, stalled agents, algorithm histogram |
| GET/PUT | `/api/readiness/config` | — / op/admin | per-tenant readiness-v2 scoring weights, remediation bonus cap and grace period (validated; audit-logged) |
| GET | `/api/search` | - | tenant-scoped global search across assets (hostname/os/IP/owner/service/tags), findings, latest-scan components and TLS certificates; `q` required (≤200 chars), `limit` 1–50 (default 20 per category), optional `type` filter (`asset`, `finding`, `component`, `certificate`, comma-separated); LIKE wildcards escaped/literal, backed by `pg_trgm` GIN indexes (schema 66); returns `{query, limit, total, assets, findings, components, certificates}` |
| GET | `/api/assets` | - | tenant-scoped paginated managed agents + latest heartbeat (`total_files_scanned`, `files_skipped`); `limit` default 500 (max 5000), `offset`, `search`, `sort` (`hostname`, `os_name`, `os_version`, `agent_version`, `observed_ip`, `status`, `last_seen`, `scan_progress`, `last_scan_severity`, `open_findings`; default `last_seen desc`), `order`, `status` (`offline`/`Idle`/`Scanning` or stored), `os_name`, `severity` (min last-scan risk), `date_from`/`date_to`; always returns `X-Total-Count`; opaque `cursor` enables keyset pagination for default `last_seen desc, host_uuid asc` ordering (offset must be 0, incompatible sort/order/invalid cursor → `400`) and full pages return `X-Next-Cursor` (the total still reflects all matching filters) |
| GET | `/api/assets/metadata` | - | tenant-scoped asset metadata list (`owner`, `business_service`, `criticality`, `tags`, `lifecycle_status`, optional `department_id`); optional filters `lifecycle_status`, `criticality`, `owner`, `business_service`, `department_id` (exact UUID or `unassigned`/`none`), `tag`, `q` |
| GET | `/api/assets/registry/export` | - | tenant-scoped JSON asset registry export (host identity + metadata, `X-Total-Count`, `Cache-Control: no-store`, audit `ASSET_REGISTRY_EXPORT`) |
| POST | `/api/assets/registry/import` | operator/admin | batch partial metadata update by `host_uuid` (`{dry_run, assets:[...]}`; existing caller-tenant assets only; all-or-nothing validation with per-index `errors`; max 1000 entries; normalizes/validates fields including optional same-tenant `department_id`, audits per-asset changes with `source=registry_import` plus `ASSET_REGISTRY_IMPORT` summary; returns `{dry_run,total,changed,applied,unchanged,items}`) |
| GET | `/api/assets/metadata/{host_uuid}/history` | - | tenant-scoped metadata snapshot history (newest first, up to 200; `updated`/`deleted` snapshots with `changed_by`/`changed_at`; `X-Total-Count`, `no-store`; 404 for unknown/cross-tenant assets) |
| GET/PUT/DELETE | `/api/assets/metadata/{host_uuid}` | - / operator/admin | read (defaults when unset) / partial-update owner, business_service, criticality (`low\|medium\|high\|critical`), tags (max 32, deduped, ≤64 chars each), lifecycle (`active\|quarantined\|decommissioned`, optional `decommission_reason`), optional `department_id` (validated against same-tenant departments; unknown/cross-tenant returns `400`) / delete metadata. Validates asset belongs to caller tenant (`404` cross-tenant); operator/admin writes; audit `ASSET_METADATA_UPDATE`, `ASSET_DECOMMISSION` (entering decommissioned) or `ASSET_RECOMMISSION` (leaving) |
| GET/PUT/DELETE | `/api/admin/cmdb` | admin | get caller-tenant CMDB sync config (`{configured:false}` when absent; password never returned, only `password_configured`) / save `{provider:servicenow\|device42, base_url, resource?, query?, username, password?, clear_password?, field_mapping?}` with URL/resource/mapping validation, encrypted password preserved when blank, audit `CMDB_CONFIG_UPDATE` / delete config (`404` absent, audit `CMDB_CONFIG_DELETE`); includes last sync status/error/counts |
| POST | `/api/admin/cmdb/sync` | admin | fetch up to 1,000 records from ServiceNow Table API (`/api/now/table/{resource}`, `sysparm_query`, `sysparm_display_value=all`) or Device42 devices endpoint with decrypted Basic auth, match existing caller-tenant assets by hostname or host UUID, apply mapped owner/business_service/criticality/tags with metadata validation/history and tag merge, skip unchanged/unmatched/invalid records; records last status/counts and audits `CMDB_SYNC` plus `CMDB_ASSET_UPDATE` per changed asset; `400` unconfigured/invalid response, `502` upstream errors |
| GET/PUT/DELETE | `/api/admin/pki` | admin | get caller-tenant external PKI config (`{configured:false}` when absent; token never returned, only `token_configured`, plus `username` for Keyfactor) / save Vault `{provider:"vault", base_url, mount?, role, namespace?, token?, clear_token?}`, Venafi `{provider:"venafi", base_url?, token?, clear_token?}` or Keyfactor `{provider:"keyfactor", base_url, username?, token?, clear_username?, clear_token?}` (Venafi base URL defaults to `https://api.venafi.cloud`; Keyfactor requires base URL and uses username+token as Basic auth or token alone as Bearer; mount/role/namespace ignored for Venafi/Keyfactor); token encrypted at rest, preserved when blank only for the same provider, Keyfactor username preserved when blank/clearable with `clear_username`, and token required on create/provider switch; audit `PKI_CONFIG_UPDATE` / delete config (`404` absent, audit `PKI_CONFIG_DELETE`); includes last issue and last inventory sync status/error/count metadata |
| POST | `/api/admin/pki/sync` | admin | sync external certificate inventory with optional `{limit}` 1-500 default 200: Vault lists `GET /v1/{mount}/certs?list=true` and fetches details per serial (`/v1/{mount}/cert/{serial}`) via SSRF-safe client; Venafi lists `GET {base_url}/outagedetection/v1/certificates?limit=N` with `tppl-api-key` header via SSRF-safe client; Keyfactor lists `GET {base_url}/KeyfactorAPI/Certificates` (or `{base_url}/Certificates` when base URL ends with `/KeyfactorAPI`) with paging/revoked/expired query params, `x-keyfactor-requested-with: APIClient` and Basic/Bearer auth; maps serial/CN/subject/issuer/validity/status metadata and atomically replaces provider-scoped cached tenant inventory (stale serials removed, failures preserve last good inventory); records last inventory status/error/count/time and audits `PKI_INVENTORY_SYNC`; returns `{status,provider,count,total_keys,truncated,synced_at}`; `400` unconfigured/invalid limit, `500` missing/undecryptable credential, `502` provider/list/cert/parse errors |
| GET | `/api/pki/certificates` | authenticated | list caller-tenant cached external PKI certificates ordered by expiry (`X-Total-Count`; fields `serial_number`, `provider`, `common_name`, `subject`, `issuer`, `not_before`, `not_after`, `revoked_at`, `certificate_pem`, `synced_at`) |
| GET/PUT/DELETE | `/api/admin/kms` | admin | get caller-tenant external KMS config (`{configured:false}` when absent; secrets never returned, only `secret_configured`/`token_configured`/`session_token_configured`) / save AWS `{provider:"aws_kms", region, base_url?, access_key_id, secret_access_key?, session_token?, clear_secret?, clear_session_token?}` or Vault Transit `{provider:"vault_transit", base_url, mount?, namespace?, token?, clear_token?}` with provider-specific URL/region/mount/namespace/credential validation, encrypted secrets preserved when blank only for the same provider, audit `KMS_CONFIG_UPDATE` / delete config (`404` absent, audit `KMS_CONFIG_DELETE`); includes `mount`/`namespace` and last sync status/error/count/at |
| POST | `/api/admin/kms/sync` | admin | for AWS KMS paginate `ListKeys` and call `DescribeKey` per key with SigV4-signed requests; for Vault Transit list `/v1/{mount}/keys?list=true` and read `/v1/{mount}/keys/{name}` with token/namespace headers; optional `{limit}` 1-500 default 200, atomically replace cached tenant keys (stale keys removed, failures preserve last good inventory), record last sync metadata and audit `KMS_INVENTORY_SYNC`; returns `{status,provider,count,total_keys,truncated,synced_at}`; `400` unconfigured/invalid limit, `502` upstream/list/describe/read/parse errors |
| GET | `/api/kms/keys` | authenticated | list caller-tenant cached external KMS keys ordered by key ID (`X-Total-Count`; fields `key_id`, `provider`, `arn`, `account_id`, `description`, `key_manager`, `key_state`, `key_spec`, `key_usage`, `origin`, `enabled`, `multi_region`, `latest_version`, `creation_date`, `deletion_date`, `synced_at`) |
| GET | `/api/agents/{id}/...` | — / op/admin | per-agent detail, scans, connections; scan-control commands (op/admin) |
| POST | `/api/agents/{id}/quarantine` | op/admin | quarantine a caller-tenant agent with optional `{reason}` (≤500 chars, no control chars); persists active quarantine state and audit `AGENT_QUARANTINE`; while active durable janus-agent commands and signed migration commands are not drained/claimed for delivery (kept queued until release); `400` invalid body/reason, `403`, `404` unknown/cross-tenant agent |
| POST | `/api/agents/{id}/quarantine/release` | op/admin | release active quarantine and resume command delivery; audit `AGENT_QUARANTINE_RELEASE`; `403`, `404` unknown/cross-tenant or not quarantined |
| GET | `/api/agents/{id}/diagnostics/bundle` | op/admin | collect redacted diagnostic bundle for a caller-tenant agent: asset identity/version/last-seen/lifecycle, active quarantine state, effective scan config, 24h command total/failed counts, redacted diagnostics logs (bearer tokens, api_key/token/secret/password/authorization assignments, URL credentials, PEM private keys, sk- keys) and `diagnostics_redactions` count; audit `AGENT_DIAGNOSTICS_BUNDLE`; `403`, `404` |
| GET | `/api/components` | — | paginated latest-scan CBOM components with `X-Total-Count` always present; `limit` default 100 (500 when no pagination params), values above 500 clamp to 500 instead of resetting; `offset`, `search`, `sort` (`name`, `version`, `component_type`, `file_path`, `language`, `bom_ref`, `host_uuid`, `scan_finished`; default `scan_finished desc`) and `order` (`asc`/`desc`, case-insensitive) plus deterministic tie-breaks; opaque `cursor` enables keyset paging for default `scan_finished desc, host_uuid asc, bom_ref asc, scan_id asc` ordering (offset=0 and default sort/order required, otherwise `400`), full pages return `X-Next-Cursor` and `X-Total-Count` remains the filtered total |
| GET/POST | `/api/findings/views` | — / op/admin | tenant-shared saved findings views: GET lists caller-tenant views (`name`, `search`, `sla_only`, `min_confidence`, `sort_col`, `sort_dir`, `updated_by`/timestamps, `X-Total-Count`); POST upserts by name (1-64 chars, search ≤200, confidence 0-1, sort pair empty or severity/algorithm + asc/desc, max 100 views/tenant → `409`), validates, audits `FINDING_VIEW_SAVE`; operator/admin writes |
| DELETE | `/api/findings/views/{id}` | op/admin | delete a caller-tenant saved view (`404` cross-tenant/unknown), audit `FINDING_VIEW_DELETE` |
| GET | `/api/findings` | — | paginated findings with `X-Total-Count` always present; `limit` default 50 (200 when no pagination params), values above 500 clamp to 500; `offset`, `search`, `status`, `severity_gte`/`severity_lte` (1-5), `min_confidence` (0-1), `sla_breached` (`true`/`false`; open assignments past due date), `sort` (`severity`, `algorithm`, `asset_ref`, `policy_rule_id`, `created_at`, `status`, `hostname`, `host_uuid`; default `severity desc`) and `order` (`asc`/`desc`) plus `finding_id` tie-break; opaque `cursor` enables keyset paging for default `severity desc, finding_id asc` ordering (offset=0 and default sort/order required, otherwise `400`), full pages return `X-Next-Cursor` and `X-Total-Count` remains the filtered total; `include_baselined=true` includes findings covered by active tenant baselines (excluded by default); invalid `min_confidence`/`sla_breached`/`include_baselined` return `400`; department-scoped sessions restrict results to findings on assets whose metadata department is in the scope subtree (stale/missing scope returns an empty list) |
| GET/POST | `/api/finding-baselines` | — / op/admin | tenant finding baseline registry with expiry/revocation audit: GET lists baselines with computed `status` (`active`/`expired`/`revoked`), optional `status` filter, `X-Total-Count`; POST upserts by normalized `asset_ref` (line suffix stripped/backslashes normalized) + `policy_rule_id` + `algorithm` with `reason`, optional future `expires_at` or `ttl_hours` (1-8760, mutually exclusive), validates, caps 500 baselines/tenant (`409`), audits `FINDING_BASELINE_SAVE` |
| DELETE | `/api/finding-baselines/{id}` | op/admin | revoke a tenant baseline idempotently (sets revocation time/actor once), `404` cross-tenant/unknown, audits `FINDING_BASELINE_REVOKE` |
| GET | `/api/hosts/{id}/findings` | — | findings from a host's latest scan |
| GET | `/api/reports/{scan_id}/findings` | — | findings of a specific scan |
| GET | `/api/scan-config/schema` | — | canonical scan-parameter schema (defaults + limits) |
| GET | `/api/confidence/report` | — | per-rule finding confidence stats |
| GET | `/api/sla/metrics` | — | crypto-health SLA dashboard data |
| GET | `/api/report/compliance`, `/api/report.html` | — | HTML compliance report |

## Findings (mutate)

| Method | Path | Role | Purpose |
|---|---|---|---|
| PUT | `/api/findings/{id}/status` | op/admin | `{status}` with `status` one of `open`, `accepted_risk`, `false_positive`, `remediated` → `200 {finding_id,status,updated_by}` (actor derived from session JWT; client-supplied `updated_by` ignored; WS `finding_status`); `400` on invalid JSON or invalid status value, `403` for viewer or insufficient permission scope, `404` for unknown/cross-tenant finding or department-scoped session whose scope excludes the finding's asset department |
| GET, POST | `/api/findings/{id}/timeline` (GET), `/api/findings/{id}/comments` (GET/POST), `/api/findings/{id}/assign` (POST) | varies | occurrence timeline (GET); comments (GET/POST) + assignment (POST, write role); department-scoped sessions require the finding's asset department in scope (`404` otherwise) |
| POST | `/api/findings/bulk-update` | op/admin | bulk status change over a set/filter of findings (UX-002) |

```bash
curl -X PUT http://localhost:8080/api/findings/$ID/status \
  -H "Authorization: Bearer $JWT" -H 'content-type: application/json' \
  -d '{"status":"accepted_risk","updated_by":"alice"}'
```

## Policies

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/policies` | - | tenant effective active version, available profiles (built-ins plus tenant-local overrides) and pending `scheduled` activation (`version`, `effective_at`, `scheduled_by`, or null) |
| POST | `/api/policies/active` | op/admin | `{version}` activates immediately (clears any schedule, clears schedule, WS tenant `policy_switched`, audit `ACTIVATE_POLICY_PROFILE`) or `{version, effective_at}` (future RFC3339) schedules activation for the caller tenant (audit `SCHEDULE_POLICY_PROFILE`); the policy schedule worker promotes due schedules with `FOR UPDATE SKIP LOCKED`, audits `APPLY_POLICY_SCHEDULE` and broadcasts `policy_switched` |
| POST | `/api/policies/create` | op/admin | create a tenant-local profile (version sanitized to `[A-Za-z0-9._-]`) |
| PUT/DELETE | `/api/policies/{version}` | op/admin (DELETE admin) | upsert / delete a tenant override; active and built-in-only profiles cannot be deleted |
| POST | `/api/policies/import` | op/admin | import a tenant-local YAML profile (creates an `import` revision snapshot) |
| GET | `/api/policies/{version}/export` | op/admin | export caller tenant's override (falling back to the built-in profile) as YAML |
| GET | `/api/policies/{version}/revisions` | op/admin | newest-first tenant-scoped revision snapshots (`revision_id`, `action`, `changed_by`, `created_at`, `profile_sha256`); built-ins report `built_in: true` with no snapshots |
| GET | `/api/policies/{version}/revisions/{id}` | op/admin | one snapshot metadata + decoded profile (404 cross-tenant/unknown) |
| GET | `/api/policies/{version}/diff` | op/admin | field-level diff between `?from=` and `?to=` revisions; without query parameters compares previous vs latest |
| POST | `/api/policies/{version}/rollback` | op/admin | `{revision_id}` restores a snapshot as a new `rollback` revision (audit `ROLLBACK_POLICY_PROFILE`, tenant WS `policy_switched` with `action=rolled_back`) |
| GET/POST | `/api/policies/{version}/proposals` | op/admin | maker-checker policy change workflow: GET lists tenant proposals (`?status=pending\|approved\|rejected\|all`, `X-Total-Count`, decoded profile); POST creates a pending proposal (`{profile, action:update\|import, note}`, profile version must match path, note ≤256, max 50 pending per version → `409`, audit `POLICY_PROPOSAL_CREATE`); nothing is applied until approval |
| POST | `/api/policies/{version}/proposals/{id}/approve`, `/reject` | admin | approve/reject a pending proposal with optional `{note}`; requester cannot decide their own proposal, cross-tenant/unknown → `404`, already-decided → `409`; approval atomically applies the profile + `approved` revision snapshot and broadcasts `policy_switched`; audits `POLICY_PROPOSAL_APPROVE`/`POLICY_PROPOSAL_REJECT` |
| GET | `/api/policies/{version}/bundle` | op/admin | export an Ed25519-signed policy bundle JSON (`bundle_version`, `algorithm`, `key_id`, `created_at`, `tenant_id`, `version`, `profile`, `profile_sha256`, `signature`) for the caller tenant; audits `POLICY_BUNDLE_EXPORT`; `404` unknown profile, `503` when no signing secret |
| GET | `/api/policy-signing-key` | authenticated | publish policy bundle verification key `{algorithm:"ed25519", key_id, public_key}` (base64); `503` when no signing secret |
| POST | `/api/policies/import-bundle` | op/admin | verify a signed policy bundle (key id, profile SHA-256, Ed25519 signature, caller-tenant match) and stage it as a pending maker-checker policy proposal (`import`/`update`, 50-pending cap → `409`) without applying it; audits `POLICY_BUNDLE_IMPORT`; `400` for malformed/tampered/wrong-key/wrong-tenant bundles |
| GET/PUT/DELETE | `/api/admin/policy-git` | admin | get caller-tenant Git policy sync config (`{configured:false}` when absent; token never returned, only `token_configured`) / save `{provider:github\|gitlab, repository:owner/repo, path, branch? default main, base_url? HTTPS or localhost HTTP, token?, clear_token?, write_back_status?, status_context? default janus/policy-sync}` with safe repo/branch/path/context validation, token encrypted at rest and preserved when blank, audit `POLICY_GIT_CONFIG_UPDATE` / delete config (`404` when absent, audit `POLICY_GIT_CONFIG_DELETE`); includes last sync and last write-back state/context/sha/error/timestamp |
| POST | `/api/admin/policy-git/sync` | admin | fetch configured GitHub contents API or GitLab raw file (token decrypted for upstream auth only), validate YAML/JSON policy version, and stage a pending maker-checker policy proposal (`import`/`update`) with Git provenance note; when `write_back_status` is enabled resolves branch head commit and posts a best-effort GitHub/GitLab commit status (`success`/`failure`, context, description), returning `writeback:{attempted,posted,state,context,sha?,error?}` and recording `last_writeback_*` plus audit `POLICY_GIT_WRITEBACK`; `201 {status:"pending_approval", proposal, git:{provider,repository,branch,path,revision,synced_at}}`; records sync status/error/revision/proposal id, audits `POLICY_GIT_SYNC`, `400` invalid config/profile/path (`409` 50 pending limit), `502` upstream fetch/decode errors; approve/reject via proposals endpoint |
| POST | `/api/policies/dry-run` | op/admin | preview impact of `{version}` or inline `{profile}`, optional `max_hosts` (1-2000, default 500): re-evaluates each active tenant asset's latest stored telemetry offline under active and candidate profiles (OSV network skipped) and returns current/candidate counts, affected hosts, added/removed/severity-changed findings (samples capped at 50) and truncation flags |
| GET | `/api/policy/rules`, `/api/policy/rules/{id}` | — | versioned compliance control pack (with a tamper-evident `attestation`, WP-017) |
| GET | `/api/compliance/exceptions` | op/admin | list tenant compliance exceptions (pending/active/rejected/revoked/expired) |
| POST | `/api/compliance/exceptions` | op/admin | request an exception (`rule_id`, `reason`, optional `asset_ref`, `ttl_hours`); stored as `pending` and audited |
| POST | `/api/compliance/exceptions/{id}/approve` | admin | approve a pending exception (requester cannot approve their own); audited |
| POST | `/api/compliance/exceptions/{id}/reject` | admin | reject a pending exception (requester cannot decide their own); audited |
| DELETE | `/api/compliance/exceptions/{id}` | op/admin | revoke an exception immediately; audited |
| GET | `/api/compliance/frameworks` | - | framework mapping packs (NIST PQC, CNSA 2.0, SP 800-57, ISO 27001, SOC 2) with rule mappings and evidence requirements |
| GET | `/api/compliance/evidence` | - | tenant evidence bundle: framework control status/gaps, overview, exceptions, audit-chain verification |
| GET | `/api/audit-pack` | admin | no-store JSON attachment (`janus-audit-pack-v1`, filename `janus-tenant-<id>-audit-pack.json`) bundling tenant settings, active policy profile/revisions, overview, up to 1000 findings, framework control results, compliance exceptions, finding baselines, 90-day posture snapshots, audit-chain verification and up to 500 recent audit logs; audits `AUDIT_PACK_EXPORT` without secret values |

## Migrations

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/migrations` | — | migration history (includes `change_ticket` when linked) |
| GET | `/api/migrations/status` | — | tenant-scoped read-only migration command status dashboard: `total`/`active`/`dry_run` counts; active command counts by `state` (`pending`, `locked`, `applying`, `validating`, `rolling_back`, `succeeded`, `failed`, `unspecified`), `delivery` (`queued`, `pending_approval`, `delivering`, `delivered`, `rejected`, `other`) and `approval` (`not_required`, `pending`, `approved`, `rejected`, `other`); `in_flight`, accurate `stalled` count (in-flight active command with `updated_at` older than 900s `stalled_after_seconds`), `failed`, `succeeded`, `pending_approval`; `in_flight_commands` (up to 100 oldest-updated active in-flight rows with hostname, service, state, delivery/approval, requester, `change_ticket`, `stalled`, `age_seconds`, `state_age_seconds`, `last_error`); `recent_failures` (up to 20 newest active failures with `last_error`); dry-run transactions counted only in `total`/`dry_run` |
| POST | `/api/migrations/enqueue` | op/admin | enqueue an HMAC-signed migration (`dry_run` default true); optional `change_ticket` (≤128 chars, no control chars, trimmed; `400` malformed); active `dry_run:false` requires `X-Janus-Step-Up` (`403` `code:step_up_required` otherwise) and must pass the tenant maintenance/blackout window gate (active blackout -> `409` `code:migration_blackout_window`; outside maintenance when tenant `enforce_maintenance_windows` is true -> `409` `code:outside_maintenance_window`; lookup failure -> `503` `code:migration_window_unavailable`; refusals audit `MIGRATION_WINDOW_BLOCKED`; dry-run is never window-gated), then the ITSM change-ticket gate (when tenant `require_change_ticket` is true, active commands without `change_ticket` return `409` `code:migration_change_ticket_required`; settings lookup failure -> `503` `code:migration_change_ticket_unavailable`; refusals audit `MIGRATION_CHANGE_TICKET_BLOCKED`, dry-run unaffected; accepted tickets appear in `ENQUEUE_MIGRATION` audit details as `change_ticket=...`); when a tenant m-of-n approval policy is set, active commands are held with `delivery_status=pending_approval` until distinct admin approvals release them (`X-Janus-Approval-Status` response header and `approval_status` in audit details; policy lookup failure fails closed `503` `code:migration_approval_policy_unavailable`) |
| POST | `/api/migrations/blast-radius` | op/admin | read-only bulk blast-radius preview `{wave_plan_ids?: string[] (max 50), host_uuids?: string[] (max 500), algorithm?: string}`; at least one scope required; selected waves contribute `asset_ids` and `algorithm_targets` (explicit `algorithm` overrides targets with case-insensitive substring match; no algorithms means all open findings). Returns `scope` (resolved/missing hosts, effective algorithms), `risk_score` 0-100 with `risk_factors` and `risk_level` (`low` <20, `medium` <45, `high` <70, `critical` >=70), `summary`, per-host criticality/lifecycle/metadata and open-finding/in-flight-migration counts (open findings exclude remediated/accepted_risk/false_positive; dry-run migration transactions excluded), selected `waves`, transitive `dependent_waves` with `blocked_by`/`blocked` (planned dependent whose dependencies are not completed), `open_migrations` (in-flight non-dry-run commands), `findings_by_severity`, `algorithms`, `warnings` and `policy` gates (`required_approvals`, `enforce_maintenance_windows`, `require_change_ticket`); active blackout/maintenance windows evaluated half-open at request time; no side effects/audits; `400` empty/oversized scope or invalid JSON, `404` unknown wave plan in caller tenant |
| GET/PUT/DELETE | `/api/migrations/approval-policy` | - / admin | get tenant m-of-n migration approval policy (`required_approvals` 1-10, `configured=false` and `required_approvals=0` when unset) / upsert `{required_approvals: 1-10}` (admin; audit `MIGRATION_APPROVAL_POLICY_UPDATE`) / remove override (admin, `404` when unset; affects future enqueues only, audit `MIGRATION_APPROVAL_POLICY_DELETE`); `400` invalid body, `403` non-admin |
| GET | `/api/migrations/approvals` | - | list caller-tenant policy-gated migration command approvals (`?status=pending` default, `approved`, `rejected`, `all`; `X-Total-Count`; each item has `approval_status`, `approval_required`, `approval_count`, `delivery_status`, `requester`, `change_ticket`, `approvals` vote history) |
| POST | `/api/migrations/approvals/{command_id}` | admin | cast one admin approval/rejection vote `{decision: approve\|reject, note? <=500}` on a pending command: approver must differ from `requester` and prior voters and be built-in admin (not scoped permission group); threshold approvals release command to `delivery_status=queued`/`approval_status=approved`, any reject sets `rejected` (never delivered by agents); `200` updated view, `400` validation, `403` non-admin, `404` cross-tenant/unknown, `409` self-approval/already voted/not pending; audits `MIGRATION_APPROVE`/`MIGRATION_REJECT` |
| POST | `/api/sandbox/simulate` | — | dry-run preview: recommended KEM/sig, unified-diff patch, impact, checklist |
| POST | `/api/lab/simulate` | — | PQC lab algorithm-migration preview |

```bash
curl -X POST http://localhost:8080/api/migrations/enqueue \
  -H "Authorization: Bearer $JWT" -H 'content-type: application/json' \
  -d '{"host_uuid":"...","target_service":"nginx","config_path":"/etc/nginx/nginx.conf","patch_unified_diff":"...","dry_run":true}'
```

## Crisis response

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/crisis/scenarios` | — | built-in crypto crisis scenario catalog (`qday_public_key`, `rsa_broken`, `sha1_broken`, `tls_downgrade`) with `schema_version` (`janus-crisis-plan-v1`), severity/urgency, affected/safe algorithm patterns, replacement targets, recommended profile and containment steps, plus deterministic recipe catalog `recipes[]` (`nginx.tls_protocols`, `nginx.tls_ciphers`, `apache.tls_protocols`, `apache.tls_ciphers`, `ssh.sshd_crypto_hardening`, `windows.schannel_disable_legacy`; id/version/title/description/service/payload_schema/applies_when) |
| POST | `/api/crisis/assess` | op/admin | read-only exposure assessment and draft action plan from `{scenario_id?}` or custom `{affected_algorithms[] (≤20, each ≤64 chars), title?}` plus optional `change_ticket`; resolves open tenant findings, asset metadata, active migration commands and latest remediation suggestions; returns status `200` with ranked `business_services` and `actions` (`P0` immediate ≥75, `P1` high ≥55, `P2` medium ≥35, `P3` low: business criticality 40/30/20/10 + finding severity 35/25/15/8/3 + confidence up to 5; `automation`: `auto` = deterministic recipe match or approved validated agent-mutable suggestion, `assisted` = agent-mutable config file awaiting suggestion/approval, `manual` = source/unsupported/rejected; recipe matches carry `recipe_id`/`recipe_version`/`recipe_title`/`recipe_summary`/`recipe_payload` and take precedence over suggestions), `target_algorithm`, `priority_factors`, `recommended_steps`, `summary` (severity/automation counts, priority counts, decommissioned exclusions, in-flight migrations) and `scenario`; `400` invalid/missing scope or ticket, `404` unknown scenario; nothing persisted/audited |
| GET/POST | `/api/crisis/plans` | op/admin | `GET` list tenant crisis plans newest first with progress counters (`X-Total-Count`, actions omitted) / `POST` assess and persist a plan from the same request body as `/assess` (optional `title`; audit `CRISIS_PLAN_CREATE`) → `201` plan with action IDs, tenant/status `active`, change ticket and progress; `400`/`404` validation/scenario errors |
| GET/PUT | `/api/crisis/plans/{plan_id}` | op/admin | get plan detail with prioritized actions, progress and command/case links / update `{status: active\|mitigating\|resolved}` (sets/clears `resolved_at`; audit `CRISIS_PLAN_STATUS`); `400` invalid body/status, `404` plan not in caller tenant |
| PUT | `/api/crisis/plans/{plan_id}/actions/{action_id}` | op/admin | update an action `{status: open\|in_progress\|blocked\|done\|dismissed, last_error? ≤500 no control chars}` preserving `command_id`/`case_id` and existing `last_error` when omitted; audit `CRISIS_ACTION_STATUS`; `400` validation, `404` plan/action not found in caller tenant |
| POST | `/api/crisis/plans/{plan_id}/execute` | op/admin | execute `auto` actions: `{dry_run?: bool=true, change_ticket?, action_ids? ≤100}`; recipe actions enqueue their persisted deterministic `recipe_payload` as signed migration commands (audit `CRISIS_RECIPE_ENQUEUE`), other auto actions re-read the latest suggestion and use the shared suggestion-apply path; dry-run default, active `dry_run:false` requires `X-Janus-Step-Up` (`403` `code:step_up_required` otherwise); enforces approval, maker-checker separation for suggestions, maintenance/blackout windows, m-of-n approvals and tenant change-ticket policy; returns `attempted/enqueued/blocked/skipped` + per-action `results` (command ID or reason/status); blocked actions record `last_error`; skips non-auto selections and actions already commanded; audit `CRISIS_PLAN_EXECUTE`; `404` unknown plan, `409` plan resolved |
| POST | `/api/crisis/plans/{plan_id}/containment/activate` | op/admin | activate emergency policy containment: snapshots current active tenant policy as `previous_policy_version`, saves tenant policy profile `crisis-<plan_id>` (copy of active profile with `denied_algorithms` = scenario affected algorithms merged with existing deny list, revision action `crisis_containment`), switches active tenant policy, records `containment_policy_version`/`previous_policy_version`/`containment_activated_by`/`containment_activated_at` on the plan; audits `CRISIS_CONTAINMENT_ACTIVATE`, broadcasts `policy_switched`; matching telemetry assessments emit critical `JANUS-CONTAIN-001` (component algorithm) / `JANUS-CONTAIN-002` (network TLS parameter) findings while safe PQC patterns are never matched; returns updated plan; `409` when plan is resolved or containment already active, `404` unknown/cross-tenant plan |
| POST | `/api/crisis/plans/{plan_id}/containment/revert` | op/admin | restore the plan's recorded `previous_policy_version` as active tenant policy and clear plan containment fields; audits `CRISIS_CONTAINMENT_REVERT`, broadcasts `policy_switched`; refuses `409` when no containment is active, previous profile is unavailable, or active policy changed externally since activation; returns updated plan |
| POST | `/api/crisis/plans/{plan_id}/verify` | op/admin | verify crisis progress against current tenant findings and linked migration commands: findings `remediated`/`resolved`/missing → action `done` (clears `last_error`) with `verified_at`/`verified_by`/`verification_note` (notes include linked migration state); `done` action whose finding is still reported → reopened `open` (`outcome=reopened`); linked command `failed`/`rolling_back` → `blocked` with `last_error` `migration <id> <state>: <error>`; pending/locked/applying/validating or succeeded-with-open-finding/dry-run → `in_progress` (prior error cleared, note explains next step); manual open/blocked/in-progress statuses preserved; missing linked command noted; dismissed terminal; accepted_risk/false_positive do not auto-close. When all actions are `done`/`dismissed`, plan auto-resolves (`auto_resolved=true`, `resolved_at` set). Returns `checked`/`verified`/`blocked`/`in_progress`/`reopened`/`open`/`dismissed`, `plan_status`, `auto_resolved`, per-action `results` (previous/current status, finding/command state, note) and refreshed `plan`; audit `CRISIS_PLAN_VERIFY`; `409` resolved plan, `404` unknown/cross-tenant plan |
| POST | `/api/crisis/plans/{plan_id}/notify` | op/admin | dispatch a structured crisis event `{event?: summary\|containment\|verification (default summary), route_ids? ≤50, ignore_dedup?, dry_run?}` through the tenant's notification routes (chat/webhook/email/SIEM/Jira/ServiceNow): alert severity maps plan severity (critical 5/high 4/medium 3/low 2), finding ID `crisis-<plan_id>-<event>`, title/rule per event, description includes plan/scenario/affected algorithms/service count/finding+action progress/containment state/top 5 actions; route eligibility honors enabled, min severity, dedup window (`ignore_dedup` bypasses) and quiet hours (queues pending); dry-run returns the rendered alert without sending or recording deliveries; returns `delivered`/`queued`/`skipped`/`failed` counts and per-route outcomes (`route_id`, `route_name`, `channel`, `status`, `reason`, `delivery_id`, `error`); audit `CRISIS_PLAN_NOTIFY`; `400` invalid body/event/route_ids, `404` unknown plan or unknown/cross-tenant route ID |
| POST | `/api/crisis/plans/{plan_id}/cases` | op/admin | materialize non-auto actions without a case (`open`/`blocked`/`in_progress`, not done/dismissed) into SOC cases grouped by business service (optional `business_services[] ≤100` filter), excluding `auto` actions; 50-finding chunks with `(1/2)` title suffixes; priority P0→critical/P1→high/P2→medium/P3→low; queue `incident`, status `new`, linked findings, owner/action summary; updates action status `in_progress` + `case_id`; returns `created/actions_linked/cases`; audit `CRISIS_PLAN_CASES_CREATE`; `400` invalid body, `404` unknown plan, `409` plan resolved |

`docs/CRISIS_RESPONSE.md` covers the crisis scenario analysis, stakeholder requirements, prioritization model and roadmap. Crisis plans/actions are tenant-scoped and included in DSAR export and purge.

## Wave planning (op/admin)

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/waves` | op/admin | wave plans + readiness checklist |
| POST | `/api/waves` | op/admin | create (`name`, `wave_number≥1`, optional asset/target/dates) → `201` |
| PUT | `/api/waves/{id}` | op/admin | `{status}` state transition (planned→active/cancelled, active→completed/cancelled); `rolled_back` cannot be set here (`422`, use `/rollback`); activating a dependent before its dependencies are `completed` returns `422` |
| DELETE | `/api/waves/{id}` | op/admin | delete (only `planned`/`cancelled`; `rolled_back` is terminal and undeletable) |
| POST | `/api/waves/{id}/rollback` | op/admin | operator rollback campaign: active or completed wave → terminal `rolled_back` with `rolled_back_at`, `rolled_back_by`, optional `reason` (≤500 chars, no control chars) and `canary_decision=manual_rollback`; dependent waves stay blocked; returns updated plan; audit `WAVE_PLAN_ROLLBACK`; `400` invalid JSON, `404` unknown/cross-tenant, `409` not active/completed, `422` invalid reason |
| POST | `/api/waves/{id}/canary/evaluate` | op/admin | evaluate canary targets of an active wave using each target's latest non-dry-run migration state: any `failed`/`rolling_back` → automatic rollback (`rolled_back`, `canary_decision=auto_rolled_back`, `rolled_back_by`=actor, reason listing failed hosts, audit `WAVE_PLAN_CANARY_ROLLBACK`); all `succeeded` → promotion (`completed`, `canary_decision=promoted`, audit `WAVE_PLAN_CANARY_PROMOTE`); otherwise `pending` (wave stays active, `canary_evaluated_at` recorded, no audit). Response includes `decision`, `wave_status`, target signals (`state`: missing/pending/in_progress/rolling_back/succeeded/failed) and counts; `409` when not active or no canary targets, `404` unknown/cross-tenant |

## Crypto-agility (AGILE-01)

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/agility/scorecard` | — | fleet + per-host scorecard (`?host_uuid=` for one host) |
| POST | `/api/agility/exercise` | op/admin | run the per-adapter negotiation/agility exercise |

## LLM (optional — `503` when `JANUS_LLM_BASE_URL` unset)

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/llm/status` | — | capability mode, models, config source, `provider_region`, feature/consent state and tenant `data_region` |
| GET | `/api/llm/usage` | - | token/cost rollup + job success rate (OPS/LLM-023) |
| GET | `/api/llm/prompts` | - | versioned prompt registry metadata (`name`, `version`, `system_sha256`, `system_chars`) |
| POST | `/api/llm/prompts/dry-run` | op/admin | offline render of exact system/user messages for `{prompt_name?: "finding-verdict"|"remediation-suggestion", evidence?: object}` (max 64 KiB) with `injection_detected`/`injection_markers`, prompt version/SHA-256 and evidence bytes; no provider call |
| GET | `/api/llm/evals` | - | deterministic offline injection-defense corpus report (`mode=offline_injection_defense`, prompt versions, total/injection/benign/passed/failed, pass_rate, cases, failed_cases); does not measure live-provider accuracy |
| POST | `/api/llm/analyze`, `/analyze/batch` | op/admin | submit finding analysis (async job); `/analyze/batch` persists a durable tenant batch (`llm_batches`/`llm_batch_items`, 7-day default TTL, audit `LLM_ANALYZE_BATCH`) drained by the background worker (`JANUS_LLM_BATCH_WORKER_INTERVAL`, default 2s). When tenant `data_region` is set, analyze/batch/proxy (and queued batch processing) fail closed with `403`/worker item failure `data_residency_mismatch` unless the effective `provider_region` matches it |
| GET | `/api/llm/jobs`, `/jobs/{id}` | — | list / fetch analysis jobs (+verdict) |
| GET | `/api/llm/verdicts/{finding_id}` | — | latest verdict for a finding (`404` if none yet) |
| POST | `/api/llm/verdicts/{verdict_id}/review` | op/admin | `{decision:"approved"\|"rejected",note}` - audit only, no finding-state change |
| POST | `/api/llm/suggestions/{suggestion_id}/review`, `/apply` | op/admin | record advisory approve/reject on a remediations suggestion; `/apply` (`{dry_run?: bool, target_service?, change_ticket?}`) enqueues an approved + deterministically-validated patch as a signed migration command, enforcing maker-checker separation of duties (`409` when the approving `reviewed_by` user is the applying user or no reviewer was recorded), the maintenance/blackout window gate and the tenant `require_change_ticket` gate for active `dry_run:false` (`change_ticket` ≤128 chars/no control chars, optional `target_service`; missing ticket when required -> `409` error/audit `MIGRATION_CHANGE_TICKET_BLOCKED`; settings lookup failure -> `503`; autonomous active applies have no ticket and therefore fail closed when the tenant requires one; dry-run is unaffected); active `dry_run:false` requires `X-Janus-Step-Up` (`403` `code:step_up_required` otherwise) |
| GET | `/api/llm/provenance/{finding_id}`, `/batches`, `/batches/{id}` | — | provenance records; tenant batch list; batch progress (`total`/`queued`/`running`/`completed`/`failed`/`cancelled`/`skipped`, `status`, `done`, `jobs`, per-item `errors`) |
| POST | `/api/llm/batches/{id}/cancel`, `/batches/{id}/retry` | op/admin | cancel queued/running items (`LLM_BATCH_CANCEL`) or requeue failed items (`LLM_BATCH_RETRY`); `409` when already finished / cancelled / no failures; tenant-scoped `404` |
| POST | `/api/llm/test-connection` | admin | probe the provider (`{ok,error?}`) |
| POST | `/api/llm/proxy` | — | raw provider passthrough |

## HSM (op/admin)

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/hsm/keys` | op/admin | List keys on the configured HSM backend |
| POST | `/api/hsm/keys/generate` | op/admin | Generate a PQC key pair (ML-DSA; RSA/ECDSA refused) |
| POST | `/api/hsm/sign`, `/api/hsm/verify` | op/admin | Sign / verify with an HSM key (PQC ML-DSA). Returns 501 when `JANUS_HSM_MODE=disabled` |

HSM backend is selected by `JANUS_HSM_MODE` (`disabled`/`software`/`pkcs11`); see GUIDE §7.
Key provisioning (token discovery, ML-DSA keygen, fingerprint) is done with the bundled
**CLI**, not REST: `janus-server hsm info|keygen|list|pubkey|rm` and `janus-server gen-hmac-key`
(GUIDE §7.1).

## Certificates

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/certificates` | - | tenant-scoped TLS certificate inventory ordered by soonest expiry (`X-Total-Count`; `?state=expired\|expiring_30d\|expiring_90d\|valid\|unknown`, `host_uuid`, `q`, `limit` 1–500 default 100, `offset`); each item includes `state` and `days_until_expiry` |
| POST | `/api/certificates/csr` | op/admin | generate a PQC CSR (ML-DSA / SLH-DSA / ECDSA-P384) |
| POST | `/api/certificates/issue` | op/admin | sign `{csr_pem}` through the caller tenant's configured Vault PKI mount/role: validates PEM CSR signature, POSTs to Vault `/v1/{mount}/sign/{role}` with token/namespace, verifies returned certificate public key matches the CSR, returns `{certificate, issuing_ca, ca_chain, serial_number, common_name, not_before, not_after, issued_at}`, records last issue metadata and audits `PKI_ISSUE`; `400` invalid CSR/unconfigured, `502` Vault/upstream or certificate mismatch errors |

## Fleet config, webhooks, retention, audit

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET/POST | `/api/fleet/config` | - / op/admin | tenant-scoped fleet defaults; `?host_uuid=` returns the agent's effective config inherited as tenant defaults → matching enabled agent groups (lowest precedence first, lower `priority` number wins) → direct profile mapping, with `profile_id` and `applied_groups` (highest precedence first) source metadata (cross-tenant host returns 404). `llm_api_key` is masked on GET and preserved when echoed masked; profile fields override only non-empty/non-zero values |
| GET/POST/DELETE | `/api/fleet/profiles`, `/profiles/mapping` | - / op/admin | tenant-scoped config-profile CRUD + agent→profile mapping (profile overwrite/mapping across tenants rejected) |
| GET/POST/DELETE | `/api/fleet/groups` | - / op/admin | list (`X-Total-Count`, ordered priority ASC/name ASC) / create-or-update / delete tenant agent groups. `POST` body `{group_id? (update), name (≤128), description? (≤500), priority? 1–1000 default 100 (lower = higher precedence), enabled? default true, profile_id?, match_tags?, match_business_services?, match_criticalities?, match_os?, static_host_uuids?}`; selectors union static host UUIDs with dynamic criteria (all non-empty criteria must match; OS substring case-insensitive; tags/services/criticalities exact case-insensitive; max 100 entries each, 128 chars, deduped case-insensitively); requires at least one selector; profile/cross-tenant update `404`, duplicate case-insensitive name `409`, `400` validation, `403` viewer; audits `FLEET_GROUP_SAVE` / `FLEET_GROUP_DELETE` |
| GET | `/api/fleet/groups/members` | - | preview tenant assets matching group `?id=` (active/non-decommissioned assets, static/dynamic selectors) returning `{group_id, count, members:[{host_uuid, hostname, os_name, business_service, criticality, tags}]}` and `X-Total-Count`; `400` missing id, `404` unknown/cross-tenant group |
| POST | `/api/fleet/groups/bulk` | op/admin | apply a bulk action to every current member of a group: `{group_id, action: scan-now\|scan-pause\|scan-resume\|scan-cancel\|upgrade\|assign-profile, profile_id?}`. Scan and `upgrade` actions enqueue one durable `janus-agent` control command per member (`upgrade` triggers the agent's immediate signed update check/apply subject to `auto_update` and the tenant rollout policy); `assign-profile` requires a caller-tenant `profile_id` and synchronously updates direct profile mappings while recording each prior mapping for rollback. Persists operation + per-agent items transactionally, returns `202` with progress/items; `400` validation, `403` viewer, `404` unknown group/profile, `409` no matching agents or >1000 members; audits `FLEET_BULK_OPERATION_CREATE` and broadcasts `fleet_bulk_operation` |
| GET | `/api/fleet/bulk-operations` | - | list tenant bulk operations newest first (`?limit=` 1–200 default 50, `X-Total-Count`) with derived status/progress (`queued`/`in_progress`/`completed`/`partially_completed`/`failed`/`rolled_back`/`rollback_partial`) and counts; items omitted |
| GET | `/api/fleet/bulk-operations/{operation_id}` | - | one tenant bulk operation with per-agent items and command/rollback status (`404` unknown/cross-tenant); scan items derive `delivered`/`executing`/`completed`/`failed` + error output from the linked agent command |
| GET | `/api/fleet/health` | - | tenant fleet health summary (`recommended_version` from server version, totals/healthy/stalled/quarantined/version_drift/command_failures/alerts) and per-agent alerts: `agent_stalled` (last_seen outside stall window, high), `agent_version_drift` (agent version differs from recommended, medium), `agent_command_failures` (≥3 failed or strict majority of ≥2 janus-agent commands in 24h, high), `agent_quarantined` (active quarantine or asset lifecycle quarantined, medium with reason/actor/time); each agent includes health/version/command counters and alert messages |
| GET/POST/DELETE | `/api/fleet/plugins` | - / op/admin | tenant plugin registry list (`X-Total-Count`, entries ordered name ASC/version DESC) / create-or-update by `plugin_id` / delete `?id=`. Fields: `name` (`[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`), `version` (`[A-Za-z0-9][A-Za-z0-9_.+-]{0,31}`), `description` ≤500, `command` non-empty ≤512, `args[]` ≤32 entries ≤512, `timeout_seconds` 1–3600 default 30, `max_memory_mb` 64–65536 default 512, `max_cpu_percent` 1–100 default 50, `enabled` default true (preserved on update when omitted); duplicate tenant `name`+`version` `409`, unknown/cross-tenant update `404`, validation `400`; audits `PLUGIN_REGISTRY_SAVE`/`PLUGIN_REGISTRY_DELETE`. Usage health derived per plugin name from latest-scan `agent-plugin-output` components for tenant: `agents_reporting`, `last_reported_at`, `health` = `disabled` (disabled), `no_data` (no reporting agents), `stale` (last report >30 days), `healthy` otherwise |
| GET | `/api/fleet/plugins/{id}/manifest` | - | render deterministic agent-compatible `manifest_toml` (`name`, `command`, `args`, `timeout_seconds`, `max_memory_mb`, `max_cpu_percent`) plus `sha256` and HMAC-SHA256 `signature` over the TOML bytes using the server command signing key (matches agent `plugin.toml`/`plugin.toml.sig` verification); returns `{plugin_id, name, version, enabled, manifest_toml, sha256, signature, signature_algorithm:"hmac-sha256", key_source:"command_signing_key", signed_at}`; `404` unknown/cross-tenant or bad route, `405` non-GET, `503` signing key unconfigured |
| POST | `/api/fleet/bulk-operations/{operation_id}/rollback` | op/admin | roll back an `assign-profile` operation: restores each captured previous mapping (or clears mapping when none existed) if current mapping still equals the operation profile, otherwise marks that item `rollback_failed` with reason; returns updated operation (`rolled_back` or `rollback_partial`), audits `FLEET_BULK_OPERATION_ROLLBACK`; `403`, `404`, `409` not profile assignment or already rolled back |
| GET/POST/DELETE | `/api/webhooks` | - / op/admin | Tenant-scoped SIEM webhooks (only the caller's tenant is listed/alerted; URLs SSRF-validated on insert; secrets masked on GET; optional `secret_token` signs delivery bodies with HMAC-SHA256 `X-Janus-Signature: sha256=<hex>`) |
| GET | `/api/webhooks/events` | - | Webhook event catalog (`janus.finding.critical`, `janus.webhook.test`), signing header/format, delivery ids, max attempts/backoff/DLQ semantics |
| POST | `/api/webhooks/test` | op/admin | Enqueue a synthetic signed `janus.webhook.test` delivery for a tenant webhook id (`202`, audit `WEBHOOK_TEST_SEND`; `404` cross-tenant, `409` disabled) |
| GET | `/api/webhooks/deliveries` | - | Tenant signed-webhook delivery history (`?status=&webhook_id=&limit=`; statuses pending/delivering/retrying/delivered/dlq; metadata only, `X-Total-Count`) |
| GET | `/api/webhooks/deliveries/{id}` | - | One tenant delivery including JSON payload, attempts, last HTTP status/error, next attempt and delivered timestamp (`404` cross-tenant) |
| POST | `/api/webhooks/deliveries/{id}/retry` | op/admin | Reset a DLQ/retrying/failed delivery to pending for redrive (audit `WEBHOOK_DELIVERY_RETRY`; `409` delivered, `404` cross-tenant) |
| GET/POST | `/api/notifications/routes` | - / op/admin | Tenant notification routes (slack, teams, webhook, email, pagerduty, opsgenie, splunk_hec, jira, servicenow, elastic) with min severity, dedup window, UTC quiet hours; `splunk_hec` requires an HTTPS (or localhost HTTP) HEC target URL and config `token` plus optional `index`/`source`/`sourcetype`, posts `Authorization: Splunk <token>` HEC events; `jira` POSTs `/rest/api/3/issue` with Basic auth (`email`/masked `api_token`), `project_key`, optional `issue_type`; `servicenow` POSTs `/api/now/table/incident` with Basic auth (`username`/masked `password`) plus optional `urgency` 1-3 and `category`; `elastic` POSTs an ECS-style alert document to the validated target with optional masked `api_key` (`Authorization: ApiKey <key>`) and optional `dataset` (default `janus.finding`); `sentinel` POSTs a JSON record array to the validated Data Collector endpoint with required `workspace_id` and base64 masked `shared_key` (SharedKey HMAC-SHA256 Authorization, `Log-Type` from optional `log_type`, default `JanusFindings`, `x-ms-date`, `time-generated-field`) and rejects invalid base64/log types; `qradar` POSTs an offense to `<target>/api/siem/offenses` with required masked `sec_token` (`SEC` header) and severity-scaled offense fields; targets/secrets masked on reads and preserved when echoed masked on updates |
| GET/PUT/DELETE | `/api/notifications/routes/{id}` | - / op/admin | Read/update/delete one tenant route; 404 for other tenants; masked secrets echoed back are preserved |
| GET | `/api/notifications/deliveries` | - | Recent tenant delivery attempts (`status`, `attempts`, `last_error`, `next_attempt_at`) |
| POST | `/api/notifications/test` | op/admin | Send a synthetic critical alert through a tenant route and record the attempt |
| GET/POST | `/api/retention` | - / op/admin | tenant-scoped retention policy + manual tenant-only purge (purges expired telemetry/progress/diagnostics, historical scan runs/components/occurrences and terminal LLM jobs/verdicts/provenance/suggestions; audit logs retained; legal hold returns 409) |
| GET/POST | `/api/reports/schedules` | op/admin | list / create tenant-scoped scheduled reports (`name`, `format` json/pdf/csv/sarif/cyclonedx/siem/ocsf/cef/trends/compliance (`pdf` = A4 executive posture summary PDF `janus-posture-summary.pdf`; `trends` = 90-day chronological posture snapshot CSV `janus-posture-trends.csv` (`text/csv`), up to 1000 rows, header-only CSV when no snapshots exist; `compliance` = tenant HTML compliance report `janus-compliance-report.html` (`text/html`) matching `GET /api/report/compliance` with active compliance exceptions applied to critical/high counts and findings tables), `interval_hours` 1-720, `delivery_channel` webhook/email (default webhook), `enabled`; webhook requires SSRF-validated `webhook_url` and optional write-only `secret_token` masked as `has_secret`; email requires `route_id` of an enabled tenant `email` notification route with `smtp_addr`+`smtp_from` and optional comma-separated `email_to` recipients <=20 overriding route target; `webhook_url` cleared for email); create schedules next run after one interval and audits `REPORT_SCHEDULE_CREATE` |
| GET/PUT/DELETE | `/api/reports/schedules/{id}` | op/admin | read / update (blank `secret_token` preserves the stored secret; `delivery_channel` defaults to existing channel when omitted on PUT, `route_id` falls back to existing email route when omitted, `email_to` replaces override as provided; `route_id`/`email_to` cleared when switching to webhook) / delete a caller-tenant schedule (`404` cross-tenant); audits `REPORT_SCHEDULE_UPDATE`/`REPORT_SCHEDULE_DELETE` |
| POST | `/api/reports/schedules/{id}/run` | op/admin | deliver a schedule now: webhook schedules use SSRF-safe client with `X-Janus-Event: janus.report`, `X-Janus-Report-Schedule`, `X-Janus-Report-Format` and optional `X-Janus-Token`/`X-Janus-Signature` HMAC; email schedules send a MIME `multipart/mixed` attachment through the route's SMTP config (SMTP password/secrets redacted from errors); records last status/error (`502` on delivery failure), audits `REPORT_SCHEDULE_RUN` |
| GET | `/api/audit-logs` | admin | tenant-scoped operator audit trail (newest 100, each entry hash-chained) |
| GET | `/api/audit-logs/verify` | admin | verify the global audit-log hash chain → `{valid, entries_checked, broken_at_log_id?, reason?}` |
| GET/POST | `/api/tenants` | admin | list / create tenants (WP-020); `id` slug-validated `^[a-z0-9][a-z0-9_-]{0,62}$`, audit-logged |
| POST | `/api/tenant/archive` | admin | archive the caller tenant after explicit confirmation (`?confirm=<tenant_id>` or JSON `{"confirm":"<id>"}`); requires `X-Janus-Step-Up` (`403` `code:step_up_required` otherwise); `409` for default/already-archived/purged, `200` with updated tenant, audit `TENANT_ARCHIVE`. Archived/purged tenants are blocked (`403`) from normal APIs, API tokens and new local/OIDC logins; restore, DSAR export and DSAR purge remain reachable |
| POST | `/api/tenant/restore` | admin | reactivate an archived caller tenant (`confirm` required); requires `X-Janus-Step-Up` (`403` `code:step_up_required` otherwise); `409` when not archived or purged (`purged` tenants cannot be restored), `200` updated tenant, audit `TENANT_RESTORE` |
| POST | `/api/admin/release-check` | admin | release-evidence gate check |
| GET | `/api/admin/security-health` | admin | secret configuration and transport security health (`checks` with status/detail, `warnings`, `rotation_guide` env/notes); flags fallback JWT/encryption keys, missing TLS/mTLS or metrics token, LLM key state; never returns secret values |
| GET | `/api/admin/tenant-key` | admin | caller-tenant envelope data-key status: `active_key_id`, `active_key_created_at`, `key_count`, `ciphertext_formats` (`v1-legacy-kek`, `v2-envelope-dek`) and `keys` metadata (`key_id`, `status` active/retired, `created_by`, `created_at`, `retired_at`); wrapped key material is never returned; `403` non-admin |
| POST | `/api/admin/tenant-key/rotate` | admin | rotate caller-tenant envelope DEK: retires the active key (kept wrapped for decrypting existing `v2:` ciphertext) and activates a fresh AES-256 DEK for subsequent secret writes; returns `{tenant_id, rotated:true, active_key_id, previous_key_id, key}` without key material; audits `TENANT_DATA_KEY_ROTATE` with both key IDs; `403` non-admin, `405` non-POST |
| POST | `/api/admin/demo-data` | admin | seed or refresh one deterministic labelled sample asset (`janus-demo-<tenant-hash>`, hostname `janus-demo-sample`) in the caller tenant with 2 components, 3 sample findings and one TLS/network observation via the normal telemetry pipeline; preserves existing finding state by dedupe key, returns `201` with host/component/finding counts, and audits `DEMO_DATA_SEED` |
| GET | `/api/admin/onboarding-status` | admin | caller-tenant setup checklist: `{tenant_id, ready, completed, total, steps[]}` where each step has `id` (`database`, `secrets`, `transport_tls`, `identity`, `agents`, `audit`), `title`, `status` (`complete`/`attention`/`pending`/`optional`), `detail`, optional `action` anchor and `optional` flag; checks DB reachability, command/JWT/KEK secret hygiene, TLS/mTLS enforcement, OIDC config validity if present, managed agent count and audit chain verification without returning secret values or raw store errors |
| GET/POST | `/api/admin/users` | admin | list / create-or-update local users in caller tenant (`password_hash`/`mfa_secret` never returned; password reset invalidates sessions; last active admin cannot be demoted/deactivated); optional `permission_group_id` assigns a tenant permission group (admin users cannot be assigned one; empty string clears; assignment changes revoke existing sessions) |
| DELETE | `/api/admin/users/{username}` | admin | delete a local user in caller tenant (cannot delete self or last active admin) |
| POST | `/api/admin/users/{username}/revoke-sessions` | admin | revoke all existing JWT sessions for a local user in the caller tenant (`404` cross-tenant/unknown); advances the shared revocation cutoff so tokens issued before/at the revocation second are rejected on every replica, audits `IAM_USER_SESSIONS_REVOKED`, returns `{status, username, revoked_before, invalid_before, tenant_id}`; API tokens and other users are unaffected |
| GET | `/api/admin/tenant-memberships` | admin | list additional tenant memberships granted in the caller tenant (`username`, `tenant_id`, `role`, `created_by`, timestamps; array with `X-Total-Count`) |
| POST | `/api/admin/tenant-memberships` | admin | grant or update an additional tenant membership for an existing active local user outside caller tenant's primary users (`{username, role}` viewer/operator/admin); `201` new or `200` updated, audits `TENANT_MEMBERSHIP_GRANT`/`UPDATE`, `404` unknown user, `409` inactive user or primary tenant user |
| PUT | `/api/admin/tenant-memberships/{username}` | admin | update role for an existing membership in caller tenant (`{role}`); `200`, audit `TENANT_MEMBERSHIP_UPDATE`, `404` unknown/cross-tenant membership |
| DELETE | `/api/admin/tenant-memberships/{username}` | admin | revoke a membership in caller tenant; `200`, audit `TENANT_MEMBERSHIP_REVOKE`, `404` unknown/cross-tenant membership |
| GET | `/api/admin/permissions` | admin | list the scoped-RBAC permission catalog `{permissions:[{name, description}]}` (resource `read`/`write` grants such as `cases:read`, `policies:write`; admin-only capabilities are not grantable) |
| GET/POST | `/api/admin/permission-groups` | admin | list tenant permission groups / create one (`name` 1-64 chars, optional `description` ≤256, `department_id` optional same-tenant department scope, `permissions` subset of catalog, deduplicated/sorted; department-scoped groups only allow `inventory:read`, `inventory:write`, `findings:read`, `findings:write`, `cases:read` and `cases:write`; unique name per tenant -> `409`; returns `201`, audit `IAM_PERMISSION_GROUP_CREATE`) |
| GET/PUT/DELETE | `/api/admin/permission-groups/{group_id}` | admin | get / update name/description/permissions/department scope (department-scoped groups limited to inventory/findings/cases permissions; update revokes sessions of assigned users and audits `IAM_PERMISSION_GROUP_UPDATE`) / delete unassigned group (assigned to users or active API tokens -> `409`, audit `IAM_PERMISSION_GROUP_DELETE`); cross-tenant ids return `404` |
| GET/POST | `/api/admin/break-glass` | admin | list caller-tenant break-glass emergency accounts with computed `status` (`active`/`expired`/`revoked`), `active`, expiry and creator / mint a short-lived admin account (`reason` 1-256 chars, `ttl_minutes` default 60 range 5-240, quota-checked; requires `X-Janus-Step-Up`, `403` `code:step_up_required` otherwise) returning generated `username`, one-time `password` (bcrypt-hashed, never logged) and `expires_at`; audit `IAM_BREAK_GLASS_CREATE` |
| DELETE | `/api/admin/break-glass/{username}` | admin | revoke a caller-tenant break-glass account (requires `X-Janus-Step-Up`): disables the local user, advances the shared session-revocation cutoff, audits `IAM_BREAK_GLASS_REVOKE`; `404` unknown/cross-tenant, `409` already revoked |
| GET/POST/DELETE | `/api/admin/api-tokens` | admin | list metadata / mint scoped `jn_` API token (plaintext shown once; optional `permission_group_id` binds a tenant permission group resolved live on each request, rejected for admin-role tokens or unknown/cross-tenant groups; rotate preserves the binding) / revoke by `?id=` (tenant-scoped) |
| POST | `/api/admin/api-tokens/{token_id}/rotate` | admin | rotate an active, non-expired `jn_` API token in the caller tenant: replaces hash/prefix in place (preserving name/role/tenant/expiry), returns new plaintext once, immediately invalidates the previous token, audits `IAM_API_TOKEN_ROTATE`; `404` for missing/revoked/expired/cross-tenant tokens |
| GET/PUT/DELETE | `/api/admin/oidc-config` | admin | per-tenant OIDC provider config (`issuer_url`, `client_id`, masked `client_secret`, `redirect_url`, scopes, allowed domains, group claim/mappings, default role); masked secret echoed back is preserved; audit-logged |
| GET/PUT/DELETE | `/api/admin/ldap-config` | admin | per-tenant LDAP/AD config (`enabled`, `url` ldaps or localhost/StartTLS ldap, `start_tls`, `bind_dn`, encrypted/masked/preserved `bind_password`, `base_dn`, `user_filter` containing `{username}`, username/email/display/group attributes, `default_role`, `group_role_mappings`); GET returns `{configured:false}` view when absent; audit `LDAP_CONFIG_UPDATE`/`LDAP_CONFIG_DELETE`; includes last sync status/error/counts |
| POST | `/api/admin/ldap/sync` | admin | list LDAP directory users via configured service account, JIT-upsert LDAP-managed local users/profiles with group-role mapping, skip invalid usernames/local-account collisions, disable absent LDAP users and revoke their sessions, record last sync metadata and audit `LDAP_SYNC`; returns `{status,provider,seen,created,updated,disabled,skipped,synced_at}`; `400` unconfigured/disabled/invalid, `502` directory error |
| POST | `/api/auth/ldap/login` | public (rate-limited) | authenticate `{tenant?, username, password}` against enabled LDAP config, JIT-provision/update LDAP local user, map group roles, reject local-account conflicts/disabled accounts, issue JWT (`LoginResponse`) with `LOGIN_SUCCESS`/`LOGIN_FAILED` audit; `400` missing fields, `401` invalid credentials/record, `403` conflict/disabled/archived account, `404` LDAP not enabled, `502` directory unavailable |
| GET/PUT/DELETE | `/api/admin/saml-config` | admin | per-tenant SAML SP config (`enabled`, `idp_entity_id`, `idp_sso_url`, `idp_certificate_pem`, `sp_entity_id`, `acs_url`, allowed domains, group/email/display attributes, admin/operator groups, default role); GET `404` when absent; validates PEM cert/URLs/roles; audits `SAML_CONFIG_UPDATE`/`SAML_CONFIG_DELETE` |
| GET | `/api/auth/saml/login` | public (rate-limited) | `?tenant=` SP-initiated SAML login: stores single-use 10-minute state/request ID and redirects `302` to IdP SSO URL with deflated/base64 `SAMLRequest` and `RelayState`; `404` SAML not enabled, `400` invalid stored config |
| POST | `/api/auth/saml/acs` | public (rate-limited) | form-urlencoded `SAMLResponse` + `RelayState` assertion consumer: consumes single-use state, validates XML signature on signed Response and/or Assertion with IdP cert, checks issuer/destination/InResponseTo/status/timing/audience/recipient/NameID, applies domain allowlist, JIT-provisions `!sso` SAML user via `saml_identities`, maps group roles, returns `{token,role,username,tenant_id}` and audits `LOGIN_SUCCESS`/`LOGIN_FAILED`; `400` invalid form/state, `401` invalid assertion/disabled account, `403` domain/archived account |
| GET/PUT/DELETE | `/api/tenant/llm-config` | admin | caller-tenant LLM configuration: `enabled`, `capability_mode` (`disabled`/`analysis_only`/`suggest_remediation`), SSRF-validated `base_url`, write-only `api_key` (AES-256-GCM encrypted at rest with `JANUS_SECRET_ENCRYPTION_KEY`/`_FILE`, defaults to command signing key; blank update preserves key, `clear_api_key` clears it), `model_analysis`/`model_remediation`, `max_requests_per_minute` (0-10000), `max_tokens_per_request` (0-1000000), `max_tokens_per_day` (0-100000000, per-tenant daily token quota), `max_tokens_per_user_per_day` (0-100000000, per-creator quota; both enforced against `llm_provenance` since UTC midnight before provider calls, fail closed, 0 = unlimited), `input_cost_per_million_usd`/`output_cost_per_million_usd`/`max_cost_usd_per_day`/`max_cost_usd_per_user_per_day` (0-1000000; per-tenant and per-creator daily USD budgets computed from input/output tokens since UTC midnight; setting either budget requires at least one non-zero token price; fail closed before provider calls, 0 = unlimited), `air_gapped` (boolean, default false; when true `base_url` must pass the local-only URL policy — loopback/private/link-local, http or https, metadata hosts blocked — and the LLM service uses a local-only HTTP client that fails closed on any resolved public address or cross-host/public redirect; local endpoints may omit `api_key`), `provider_region` (optional 1-64 chars `[A-Za-z0-9_.:-]`; empty inherits `JANUS_LLM_PROVIDER_REGION`/env; when the tenant sets `data_region`, LLM analyze/batch/proxy and queued batch items fail closed with `403 data_residency_mismatch` unless the effective provider region matches case-insensitively), `timeout_seconds` (5-300); responses mask the key (`api_key_configured` + `config_source` `tenant`/`env`), reads/updates/deletes audited (`TENANT_LLM_CONFIG_UPDATE`/`TENANT_LLM_CONFIG_DELETE`); tenant config overrides env for analyze/analyze-batch/proxy/test-connection and batch workers, disabled/unreadable tenant configs fail closed |
| GET/PUT | `/api/tenant/feature-flags` | admin | caller-tenant feature flag overrides (`flags` maps `llm_analysis`, `scheduled_reports`, `async_exports`, `scim_provisioning` to booleans; defaults all true, partial PUT merges existing overrides, unknown keys/non-booleans rejected; audits `TENANT_FEATURE_FLAGS_UPDATE` with sorted overrides). Disabled flags return `403` with `code:"feature_disabled"` on LLM analyze/batch/proxy, scheduled-report create/update/run, `POST /api/exports`, and SCIM `/scim/v2/*`; `/api/llm/status` includes `feature_enabled`. Existing `GET`/storeless deployments default enabled |
| GET/PUT | `/api/tenant/settings` | - / admin | caller-tenant branding (`display_name`, `primary_color` `#RRGGBB`), support contacts (`support_email`, `support_url` https), quotas (`max_api_tokens`, `max_local_users`; 0 = unlimited), legal hold (`legal_hold` requiring non-empty `legal_hold_reason` ≤256 chars; cleared when released), data-residency tag (`data_region`, 1-64 chars `[A-Za-z0-9_.:-]`, optional) and LLM processing consent (`consent_llm_processing`, default true; when false `POST /api/llm/analyze`, `/api/llm/analyze/batch` and `/api/llm/proxy` return `403` `code:"consent_required"`, while `/api/llm/status` reports `consent_llm_processing`/`data_region`/`provider_region`; when `data_region` is set, LLM routing requires a matching effective `provider_region` or returns `403` `code:"data_residency_mismatch"`), plus `consent_binary_analysis` and `consent_memory_scraping` (default true; when false agent config GET forces the corresponding capability off and `PUT /api/agents/{id}/config` requesting it returns `403 consent_required`) `enforce_maintenance_windows` (default false; when true active non-dry-run migrations also require an active maintenance window while active blackout windows always block migrations) and `require_change_ticket` (default false; when true active non-dry-run migrations require a `change_ticket` reference, dry-run unaffected). Omitting the boolean/residency fields on PUT preserves stored values; read is any authenticated user; update is admin-only, tenant-scoped and audit-logged (`TENANT_SETTINGS_UPDATE` includes `data_region`/consent/maintenance/change-ticket flags) |
| GET/PUT | `/api/tenant/update-policy` | — / admin | caller-tenant agent update rollout policy (`channel` slug default `stable`, `rollout_percent` 0-100 default 100, `paused` default false, optional UTC maintenance window `maintenance_start`/`maintenance_end` as `HH:MM` both-or-neither and start≠end; windows may wrap midnight, optional `target_group_ids` ≤50 caller-tenant agent group IDs, deduped, empty = all agents, omitted on partial update preserves existing selection, and optional ordered `rollout_rings` ≤10 entries `{name (1-64 chars, unique case-insensitive), target_group_ids (≤50 tenant group IDs, deduped), rollout_percent 0-100}` where empty `target_group_ids` is a catch-all allowed only as the final ring; invalid/duplicate/unknown/out-of-order rings `400`; omitted preserves existing rings). Read is any authenticated user, update is admin-only/partial-update, validated, tenant-scoped and audit-logged (`AGENT_UPDATE_POLICY_UPDATE` includes maintenance range, `target_groups=...|all`, and `rollout_rings=name:percent:groupcount,...|none`). `GET /api/agent/upgrade?host_uuid=` resolves the host's enabled matching groups and withholds artifacts unless eligible (channel/pause/maintenance gates; when `rollout_rings` is non-empty the first matching ring or final catch-all ring selects the host's rollout percent with hash keyed by host/version/channel/ring name, taking precedence over `target_group_ids`/`rollout_percent`); `rollout_policy` reports `target_group_ids`, `rollout_rings`, `selected_ring`, `eligible` |
| GET | `/api/tenant/ropa` | admin | machine-readable Record of Processing Activities (`schema_version:"janus-ropa-v1"`) for the caller tenant (`Cache-Control: no-store`, JSON attachment): data_region, legal hold, retention days/auto-purge, LLM/binary/memory consent, LLM processor host/models/source/active status without secrets, processing activities (telemetry, LLM advisory, identity/audit, reporting/exports, binary/memory), DSAR endpoint map and notes |
| GET | `/api/tenant/data-export` | admin | DSAR/portability export bundle for the caller tenant as an `application/json` attachment (`Cache-Control: no-store`, filename `janus-tenant-<id>-export.json`): tenant record/settings, tenant LLM config (API key ciphertext stripped), policy profiles/revisions/readiness/OIDC config (client secret stripped), local users/MFA flag (hashes/MFA secrets stripped), SCIM profiles, API/enrollment tokens metadata (hashes stripped), agent credential metadata (key material stripped), assets, scan runs, telemetry summary metadata, findings/comments/assignments/lifecycle/outcomes, audit logs, fleet configs/profiles/retention, exceptions, wave plans, webhooks/signed webhook deliveries/routes/deliveries (secret/config fields stripped). Raw telemetry payload/cyclone_dx blobs are summarized only. Export is audit-logged as `TENANT_DATA_EXPORT` |
| DELETE | `/api/tenant/data` | admin | irreversibly purge the caller tenant's operational data in one transaction. Requires `X-Janus-Step-Up` (`403` `code:step_up_required` otherwise) and `?confirm=<tenant_id>` (or JSON body `{"confirm":"<tenant_id>"}`) matching the caller tenant; the `default` tenant and tenants with `legal_hold` enabled are rejected with `409`. Deletes users, tokens, credentials, assets (cascading telemetry/findings/scans/commands), policies, settings, integrations, OIDC/SCIM data, etc.; keeps the tenant row with `status="purged"` and the append-only `audit_logs` trail, records `TENANT_DATA_PURGE` with per-table counts, and returns `{status,tenant_id,deleted,audit_retained}` |
| POST | `/api/imports/cyclonedx` | op/admin | import a CycloneDX SBOM/CBOM JSON document (≤8 MiB, `bomFormat: CycloneDX`, `specVersion` required, up to 5000 components including nested ones) into the caller tenant as a synthetic asset via the telemetry pipeline. Identify the asset with `?host_uuid=<id>` (cross-tenant owners return `404`) or deterministic `?source=<label>` (`sbom-<sha256-prefix>`, optional `?hostname=`); cryptoProperties `primitive`/`parameterSetIdentifier`/`curve`/`mode` map to component algorithm names (for example `RSA-2048`, `AES-256-GCM`) with primitive→role and numeric parameter→key-bits mapping for policy assessment. The caller tenant's active policy profile assesses the imported payload to generate findings before telemetry insert. Returns `201` with host/component/algorithm/finding counts and audits `SBOM_IMPORT` |
| POST | `/api/imports/spdx` | op/admin | import an SPDX 2.x JSON SBOM (≤8 MiB, `spdxVersion: SPDX-2.*`, up to 5000 packages) into the caller tenant as a synthetic asset via the telemetry pipeline. Same `?host_uuid=<id>` (cross-tenant `404`) or deterministic `?source=<label>` / optional `?hostname=` handling; maps package name/version, `primaryPackagePurpose` to component type, `purl` external reference, `packageFileName` fallback version, and `DEPENDS_ON`/`DEPENDENCY_OF` package relationships to component dependencies. The caller tenant's active policy profile assesses imported packages (including local advisory checks) before telemetry insert. Returns `201` with component/algorithm/dependency/finding counts and audits `SBOM_IMPORT` with `format=spdx` |
| GET/POST/DELETE | `/api/admin/enrollment-tokens` | admin | tenant-scoped one-time agent enrollment tokens: list metadata + computed `status` (active/used/expired/revoked), mint `{label?,host_uuid?,expires_in_minutes?}` returning the `jen_…` plaintext once (hash stored only; requires `JANUS_AGENT_KEY_MASTER`), revoke unused by `?id=` |

**SCIM 2.0 provisioning.** SCIM clients authenticate with any admin-role bearer
credential for the tenant (preferably a dedicated `jn_.` admin API token from
`POST /api/admin/api-tokens`, or an admin session JWT). Responses use
`Content-Type: application/scim+json`; errors follow the SCIM error schema with
`status`, `detail` and `scimType` where applicable. Group role mapping is
single-valued with precedence `admin` > `operator` > `viewer` (viewer is the
default floor), and all SCIM operations emit `SCIM_*` audit entries.

| Method | Path | Role | Purpose / response |
|---|---|---|---|
| GET | `/scim/v2/ServiceProviderConfig`, `/scim/v2/ResourceTypes`, `/scim/v2/Schemas` | admin bearer | SCIM 2.0 discovery documents (ServiceProviderConfig reports patch=true, filter max 200, and bulk supported with maxOperations 100 / maxPayloadSize 1 MiB) |
| GET/POST | `/scim/v2/Users` | admin bearer | list/filter/paginate (`startIndex`, `count`, `filter=attr eq "value"` for `userName`, `externalId`, `displayName`, `id`, `active`, `emails.value`) or provision a tenant local user. Create accepts `userName`, optional `externalId`, `displayName`, `name`, `active`, `emails`, `password`; accounts without a password use the OIDC-only `!sso` placeholder and default role `viewer`; tenant user quota enforced; audit-logged |
| GET/PUT/PATCH/DELETE | `/scim/v2/Users/{id}` | admin bearer | fetch/replace/patch/delete a user in the caller tenant (`id` is the SCIM `id`/`user_id`, `userName` also accepted). PUT/PATCH support `active`, `externalId`, `emails`, `password`, path-less object values and `remove` (userName immutable); last active admin cannot be deactivated/deleted and self-delete is rejected; session revocation applies on password change |
| GET | `/scim/v2/Groups` | admin bearer | fixed role groups `admin`, `operator`, `viewer` plus tenant custom permission groups with tenant members, extension attributes and filter/pagination (`displayName`/`id eq`) |
| POST | `/scim/v2/Groups` | admin bearer | create a custom permission group (`displayName` 1-64 chars, reserved fixed-role names rejected, optional extension `urn:janus:params:scim:schemas:extension:janus:2.0:Group` with `description`, `permissions` catalog subset and `departmentId` validated like the admin API, optional `members` resolving tenant non-admin users); assigns membership + revokes affected sessions, returns `201` with `Location`, audits `SCIM_GROUP_CREATE`; `400`/`409` validation or duplicate name |
| GET/PUT/PATCH/DELETE | `/scim/v2/Groups/{id}` | admin bearer | fixed role id (`admin`/`operator`/`viewer`) or custom permission group UUID. Fixed role groups: read/replace/patch role membership (`add`/`replace`/`remove` on `members`, `members[value eq "..."]` remove; admin > operator > viewer, last active admin protected; delete `405`). Custom groups: GET, PUT replaces members and optionally rename/extension attributes (omitted extension preserves permissions/department/description), PATCH supports `members`, `displayName`, full extension object or `...:permissions`/`...:description`/`...:departmentId`, DELETE only when unassigned (`409` while users or active API tokens reference it; `204` deleted). Membership maps `local_users.permission_group_id` (admin users rejected; session revocation), audits `SCIM_GROUP_REPLACE`/`SCIM_GROUP_PATCH`/`SCIM_GROUP_DELETE` |
| POST | `/scim/v2/Bulk` | admin bearer | RFC 7644 bulk operations for `/Users` and `/Groups` (POST/PUT/PATCH/DELETE; max 100 operations, 1 MiB payload, `failOnErrors` partial-stop semantics); executes sequentially with per-operation `status`/`response`, supports `bulkId:<value>` references to created resources in later paths/data, audits `SCIM_BULK`; `400` invalid request/method/duplicate bulkId, `405` non-POST, `413` too many operations/oversize payload |

## Exports

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/export/cyclonedx` | — | CycloneDX v1.6 CBOM (JSON) |
| GET | `/api/export/sarif` | — | SARIF v2.1.0 |
| GET | `/api/export/csv` | — | findings CSV |
| GET | `/api/export/siem` | — | JSON-lines SIEM stream |
| GET | `/api/export/ocsf` | — | OCSF v1.3 Detection Finding NDJSON stream (class_uid 2004, category_uid 2, type_uid 200401, severity mapping 1-5, product metadata, device host/UUID, algorithm/rule observables, unmapped finding fields) |
| GET | `/api/export/cef` | — | ArcSight CEF finding lines (`CEF:0\|Janus\|CryptoBOM\|...`, severity 2-10, escaped header/extension fields, dvchost/externalId/algorithm/rule/status/asset_ref/migration_profile/rt/msg) |
| GET | `/api/export/audit?format=csv` | admin | tenant-scoped audit log export (JSON by default, `format=csv` supported) |
| POST | `/api/exports` | - | create an asynchronous tenant export job for `format=cyclonedx\|csv\|sarif\|siem\|ocsf\|cef\|pdf\|trends\|compliance` (`pdf` renders an A4 executive posture summary PDF `janus-posture-summary.pdf`; `trends` renders 90-day posture snapshot CSV `janus-posture-trends.csv` (`text/csv; charset=utf-8`, up to 1000 chronological points, header-only CSV if empty; snapshot store error fails job); `compliance` renders tenant HTML compliance report `janus-compliance-report.html` (`text/html; charset=utf-8`) with active exceptions applied); returns `202` metadata (`job_id`, `status=pending`), audit `EXPORT_JOB_CREATE` |
| GET | `/api/exports` | - | list caller-tenant export jobs newest-first (`?limit=1..200` default 50; `X-Total-Count`; metadata only, no bodies) |
| GET | `/api/exports/{job_id}` | - | caller-tenant job status/metadata (`pending\|running\|completed\|failed`, `filename`, `content_type`, `size`, `error`, timestamps); `404` for unknown/cross-tenant jobs |
| GET | `/api/exports/{job_id}/download` | - | download completed artifact with stored `Content-Type`/`Content-Disposition` attachment, `Cache-Control: no-store`, `X-Export-Job-ID`, audit `EXPORT_JOB_DOWNLOAD`; `409` until completed, `404` cross-tenant/unknown |

## Analytics & reporting

| Method | Path | Role | Purpose |
|---|---|---|---|
| POST | `/api/analytics/snapshot` | op/admin | capture a tenant posture snapshot (assets/components/findings/severity counts, open migrations, stalled agents, readiness score + breakdown, algorithm histogram); `201`, audit `POSTURE_SNAPSHOT_CAPTURE` |
| GET | `/api/analytics/trends` | - | chronological tenant posture snapshots (`?days=1..365` default 30, `?limit=1..1000` default 200) with `since`/`until`, `points` newest-last and `deltas` between first and last snapshot (or `null` with fewer than two points) |
| GET | `/api/analytics/remediation` | - | tenant-scoped remediation burn-down/velocity and SLA history (`?days=1..365` default 30): `daily[]` points (`date`, `created`, `resolved`, `reopened`, `resolved_on_time`, `resolved_late`, `open`, `net_change`), `totals` (`open`, `closed`, `created`, `resolved`, `reopened`, `open_at_window_start`, `net_change`, `velocity_per_day`, `mean_time_to_remediate_hours`), and `sla` (`assigned_total`, `open_overdue`, `closed_late`, `closed_on_time`, `breached_total`, `on_track_total`, `breach_rate_pct`, `due_next_7_days`, `due_next_30_days`) derived from current findings, lifecycle events and assignments |
| GET | `/api/analytics/scan-diff` | - | tenant-scoped scan comparison for `?host_uuid=` (required); optional `from`/`to` scan ids (both or neither; omitted compares the host's latest two scans). Returns `from_scan`/`to_scan` summaries, component `new`/`removed`/`changed`/`unchanged` and finding `new`/`resolved`/`regressed`/`persisting`; `400` when fewer than two scans or invalid scan arguments, `404` for unknown/cross-tenant hosts or scans |
| GET | `/api/analytics/mitigation-windows` | - | tenant-scoped mitigation/blackout/maintenance windows newest-first; optional RFC3339 `from`/`to` filter overlapping windows and `kind` filter (`annotation`, `blackout`, `maintenance`); `400` invalid timestamps, `from > to` or unknown `kind`; returns array and `X-Total-Count` |
| POST | `/api/analytics/mitigation-windows` | op/admin | create a window (`label` 1-120 chars, optional `description` <=512 chars, optional `kind` default `annotation` one of `annotation`/`blackout`/`maintenance`, RFC3339 `starts_at`/`ends_at` with `ends_at > starts_at`); `201`, audit `MITIGATION_WINDOW_CREATE` (includes `kind=`), `400` on validation errors |
| DELETE | `/api/analytics/mitigation-windows/{window_id}` | op/admin | delete a caller-tenant mitigation window; `200`, audit `MITIGATION_WINDOW_DELETE`, `404` for unknown/cross-tenant windows |
| GET | `/api/risk-register` | - | tenant risk register entries ordered by descending score (`score = likelihood * impact` from a 1-5 scale); filters `status`, `owner`, `min_score` (1-25), `q` (case-insensitive title/description/category/owner substring); returns array and `X-Total-Count`, `400` on invalid filters |
| POST | `/api/risk-register` | op/admin | create a risk register entry (`title` 1-200 chars, optional `description`/`treatment` <=2000, `category` <=64, `owner` <=120, `asset_ref` <=1024, `finding_id` <=128, `likelihood`/`impact` 1-5, `status` defaults `open`, optional RFC3339 `review_due_at`); computes score, `201`, audit `RISK_REGISTER_CREATE`, `400` on validation errors |
| GET | `/api/risk-register/{entry_id}` | - | get a caller-tenant risk register entry; `404` for unknown/cross-tenant entries |
| PUT | `/api/risk-register/{entry_id}` | op/admin | replace a caller-tenant risk register entry (validates fields and status, recomputes score); `200`, audit `RISK_REGISTER_UPDATE`, `400`/`404` validation or unknown/cross-tenant entry |
| DELETE | `/api/risk-register/{entry_id}` | op/admin | delete a caller-tenant risk register entry; `200`, audit `RISK_REGISTER_DELETE`, `404` for unknown/cross-tenant entries |
| GET | `/api/dashboards` | - | list tenant custom saved dashboards most-recently-updated first; returns array and `X-Total-Count` |
| POST | `/api/dashboards` | op/admin | create a saved dashboard (`name` 1-120 chars unique per tenant, optional `description` <=512, 1-30 `widgets` with `type` in overview/posture_trends/remediation/mitigation_windows/risk_register/findings_by_severity/asset_posture/compliance_matrix, optional `title` <=120, `width` full/half default full); `201`, audit `DASHBOARD_CREATE`, `409` duplicate name or per-tenant limit (50) |
| GET | `/api/dashboards/{dashboard_id}` | - | get a caller-tenant saved dashboard; `404` for unknown/cross-tenant dashboards |
| PUT | `/api/dashboards/{dashboard_id}` | op/admin | replace a caller-tenant saved dashboard (validates fields/widgets, unique name); `200`, audit `DASHBOARD_UPDATE`, `400`/`404`/`409` validation, missing or duplicate name |
| DELETE | `/api/dashboards/{dashboard_id}` | op/admin | delete a caller-tenant saved dashboard; `200`, audit `DASHBOARD_DELETE`, `404` for unknown/cross-tenant dashboards |
| GET | `/api/cases` | - | tenant SOC cases ordered by priority (critical→low), due time and recency; optional `status`, `priority`, `queue`, `assignee`, `overdue=true|false` and `q` filters; returns array with `X-Total-Count`, computed `overdue` flag, `escalation_count`/optional `escalated_at` from SLA escalation, approval fields (`approval_decision`, `approval_by`, `approval_at`, `approval_note`, `approval_count`, `approval_required`, `approvals` votes), and merge fields (`merged_into_case_id`, `merged_at`); department-scoped sessions only see cases with at least one linked finding and all linked findings' asset departments in the scope subtree (stale/missing scope returns `[]`; all `/api/cases/{case_id}...` routes enforce the same case scope with `404` outside scope, while SLA/approval-policy config routes and `/api/case-evidence/{evidence_id}` deletion are denied) |
| GET | `/api/cases/sla-policies` | authenticated | list effective caller-tenant case SLA policies for low/medium/high/critical (`priority`, `resolution_hours` (0 = no automatic due date), `escalation_cooldown_minutes` (default 240), `configured`, `updated_by`/`updated_at`; `X-Total-Count`) |
| GET/PUT/DELETE | `/api/cases/sla-policies/{priority}` | - / admin | get one effective priority policy / upsert `{resolution_hours: 1-720, escalation_cooldown_minutes: 5-1440 default 240}` (admin; audit `CASE_SLA_POLICY_UPDATE`) / reset to defaults (admin, `404` when not configured, audit `CASE_SLA_POLICY_DELETE`); `400` invalid priority/body |
| GET/PUT/DELETE | `/api/cases/approval-policy` | - / admin | get effective tenant approval-chain policy (`required_approvals` 1-5, default 1, `configured`, `updated_by`/`updated_at`) / set `{required_approvals: 1-5}` (admin; audit `CASE_APPROVAL_POLICY_UPDATE`) / reset to default (admin, `404` when unset, audit `CASE_APPROVAL_POLICY_DELETE`); `400` invalid body, `403` non-admin, `405` unsupported method |
| GET | `/api/cases/assignment-rules` | - | list caller-tenant queue assignment rules ordered by queue (`queue`, `assignees`, `updated_by`/`updated_at`; `X-Total-Count`) |
| GET/PUT/DELETE | `/api/cases/assignment-rules/{queue}` | - / admin | get one rule (`404` when unset) / admin upsert `{assignees: [1-50 usernames]}` deduplicated in order, rejecting whitespace/commas/control characters (audit `CASE_ASSIGNMENT_RULE_UPDATE`) / admin delete (`404` when unset, audit `CASE_ASSIGNMENT_RULE_DELETE`); `400` invalid queue/body, `403` non-admin; rules drive round-robin auto-assignment on `POST /api/cases` without `assignee` and via auto-assign endpoint |
| POST | `/api/cases` | op/admin | create a SOC case (`title` 1-200 chars, optional `summary` <=2000, `status` default `new`, `priority` default `medium`, `queue` default `triage`, `assignee` <=120, optional RFC3339 `due_at`, optional deduped `finding_ids` <=50 validated against caller-tenant findings); supports `Idempotency-Key` dedup/replay and returns `ETag` header + `etag` field; department-scoped sessions must link at least one finding and only findings in the scope subtree (`400` otherwise); when `due_at` is omitted a configured priority SLA policy sets `due_at = now + resolution_hours`; when `assignee` is omitted a configured queue assignment rule selects the next round-robin assignee (audit details include `assignment_rule=true assignee=<name>`); `201`, audit `CASE_CREATE`, `400` on validation/unknown findings; overdue open cases are claimed by the SLA worker (`JANUS_CASE_SLA_INTERVAL`) using the priority policy cooldown (default 4h), dispatch priority-mapped tenant notification alerts and audit `CASE_SLA_ESCALATE` |
| GET | `/api/cases/{case_id}` | - | get a caller-tenant SOC case (`etag` field + `ETag` header; `If-None-Match` returns `304` empty body when matching); `404` for unknown/cross-tenant cases or department-scoped sessions when the case links no findings or any out-of-scope finding |
| PUT | `/api/cases/{case_id}` | op/admin | replace a caller-tenant SOC case (requires valid status/priority/queue, validates linked findings, recomputes overdue; department-scoped sessions must keep at least one in-scope linked finding); optional `If-Match` precondition returns `412` `precondition_failed` on stale/mismatched ETag; `200` with new `ETag`/`etag`, audit `CASE_UPDATE`, `400`/`404` validation or missing case |
| DELETE | `/api/cases/{case_id}` | op/admin | delete a caller-tenant SOC case; optional `If-Match` precondition returns `412` on mismatch; `200`, audit `CASE_DELETE`, `404` for unknown/cross-tenant cases |
| POST | `/api/cases/bulk-update` | op/admin | atomically update 1-100 caller-tenant cases (`case_ids` deduped; at least one of `status`, `priority`, `queue`, `assignee`, with empty `assignee` clearing it) in one `FOR UPDATE` transaction; all IDs must exist in the caller tenant and, for department-scoped sessions, every case must be in scope (`404` otherwise and nothing is changed); moving a case into `pending_approval` from another status clears prior approval votes/decision fields while editing other fields on an already-pending case preserves votes; `200 {updated, case_ids, fields}`, `400` validation, `403` viewer, `405` non-POST, `413` body >64 KiB (`request_body_too_large`), `422` >100 IDs; audit `CASE_BULK_UPDATE` and tenant WS broadcast `case_bulk_updated` |
| POST | `/api/cases/{case_id}/approval` | admin | record one approval vote on a `pending_approval` caller-tenant SOC case (`decision` approve/reject, optional `note` <=500); requires admin distinct from case `created_by` and from prior voters; approve stays `pending_approval` with `approval_count`/`approval_required` progress until the tenant policy's `required_approvals` (default 1) distinct approvals complete, then sets status `resolved`/`approval_decision=approved`; reject immediately sets `in_progress`/`rejected`; records `approval_by`/`approval_at`/`approval_note` on final decisions, audits `CASE_APPROVE`/`CASE_REJECT` with approval counts; `400` validation, `403` non-admin, `404` unknown/cross-tenant, `409` wrong status/self-approval/already voted/conflict; re-entering `pending_approval` clears prior decision fields and votes |
| POST | `/api/cases/{case_id}/auto-assign` | op/admin | assign the next round-robin username from the caller-tenant rule for the case queue, update case `assignee`/`updated_by`, audit `CASE_AUTO_ASSIGN`; enforces department case scope (`404` out of scope), `409` for closed/merged cases or no rule for queue; `403` viewer, `405` non-POST; DSAR includes assignment rules |
| POST | `/api/cases/{case_id}/merge` | op/admin | merge this source case into `{target_case_id}` (must differ, same tenant, both non-terminal/unmerged); atomically unions deduplicated linked findings into target (max 50, else `409`), sets source status `closed` with `merged_into_case_id`/`merged_at`, moves source evidence to target, returns `{target, source}`, audits `CASE_MERGE`; `400` bad/same target, `403`, `404`, `409` closed/merged/conflict/limit |
| GET | `/api/cases/{case_id}/evidence` | - | list caller-tenant case evidence oldest-first (`evidence_id`, `case_id`, `kind` note/link, `label`, `content`, `created_by`, `created_at`; array with `X-Total-Count`; `404` unknown/cross-tenant case) |
| POST | `/api/cases/{case_id}/evidence` | op/admin | add plain-text evidence (`kind` note: 1-4000 chars, newlines/tabs allowed, other control chars rejected; `kind` link: valid http/https URL <=2048 chars; optional `label` <=120); `201`, audit `CASE_EVIDENCE_ADD`, `400`/`403`/`404` |
| DELETE | `/api/case-evidence/{evidence_id}` | op/admin | delete caller-tenant case evidence; `200`, audit `CASE_EVIDENCE_DELETE`, `404` unknown/cross-tenant evidence |
| GET/POST | `/api/cases/{case_id}/comments` | - / op/admin | list caller-tenant case comments oldest-first (`X-Total-Count`) / add plain-text comment (`body` 1-4000 chars, newlines/tabs allowed, other control chars rejected); extracts unique `@username` mentions (max 20, email-like text ignored) stored in `mentions`; audits `CASE_COMMENT_ADD`; notifies non-actor watchers (`CASE-WATCH`) and mentions (`CASE-MENTION`) through tenant notification routes; `201`, `400` validation/mention limit, `403`, `404` unknown/cross-tenant case |
| GET/POST/DELETE | `/api/cases/{case_id}/watchers` | - / op/admin | list case watchers (`X-Total-Count`) / add watcher (`{username}` optional, defaults to caller; 1-120 chars no whitespace/control chars; `added` indicates new vs existing) / remove watcher (`?username=` optional, defaults to caller; `404` when not watching); audits `CASE_WATCH_ADD`/`CASE_WATCH_REMOVE`; `400` invalid username, `403`, `404` unknown/cross-tenant case |
| GET/POST | `/api/cases/{case_id}/tickets` | - / op/admin | list caller-tenant case ITSM ticket links (`X-Total-Count`) / create or link a ticket through a caller-tenant `jira` or `servicenow` notification route (`{provider, route_id, external_key?}`; blank key creates via Jira `/rest/api/3/issue` or ServiceNow `/api/now/table/incident`, non-blank key validates/fetches existing ticket); duplicate `409`, bad provider/route/key `400`, unknown route/case `404`, upstream `502`; audits `CASE_TICKET_CREATE` or `CASE_TICKET_LINK` |
| DELETE | `/api/cases/{case_id}/tickets/{link_id}` | op/admin | unlink a caller-tenant case ticket; `200`, audit `CASE_TICKET_UNLINK`, `404` unknown/cross-tenant link or case |
| POST | `/api/cases/{case_id}/tickets/{link_id}/sync` | op/admin | fetch current external ticket status using the linked route (Jira issue status/statusCategory, ServiceNow incident state by number or sys_id) via SSRF-safe client; updates link status/category/url/last sync and maps resolved/closed to case `resolved` or reopened to `in_progress`; returns `{link, case_status, case_status_changed}`; audits `CASE_TICKET_SYNC` success/error; `400` missing/incompatible route, `404` link/case, `502` upstream fetch error (records `last_sync_error` on link) |
| POST | `/api/cases/{case_id}/tickets/{link_id}/push` | op/admin | push the current case status to the linked ticket: Jira transition lookup (`/rest/api/3/issue/{key}/transitions`) and transition POST matching target statuses, or ServiceNow incident sys_id lookup + PATCH `state` (1/2/6/7); refreshes link status and returns `{status:"pushed", case_status, link}`; audits `CASE_TICKET_PUSH` success/error; `400` missing/incompatible route, `404` link/case, `502` upstream/workflow error (records `last_sync_error` on link) |
| GET | `/api/departments` | - | list tenant departments in depth-first hierarchy order with computed `depth` and `path` (`Parent / Child`), array and `X-Total-Count` |
| POST | `/api/departments` | admin | create a department (`code` 1-32 lowercase letters/digits/underscore/hyphen unique per tenant, `name` 1-120, optional `description` <=500, `manager` <=120, `cost_center` <=64, `parent_id` same-tenant existing with max hierarchy depth 8); `201`, audit `DEPARTMENT_CREATE`, `400` validation/unknown parent/depth, `409` duplicate code |
| GET | `/api/departments/{department_id}` | - | get a caller-tenant department with computed `depth`/`path`; `404` for unknown/cross-tenant departments |
| PUT | `/api/departments/{department_id}` | admin | update a caller-tenant department (validates unique code, same-tenant parent, cycle prevention and depth limit); `200`, audit `DEPARTMENT_UPDATE`, `400`/`404`/`409` validation, missing or duplicate code |
| DELETE | `/api/departments/{department_id}` | admin | delete a leaf caller-tenant department; `200`, audit `DEPARTMENT_DELETE`, `409` when the department has child departments or is referenced by a permission group, `404` for unknown/cross-tenant departments |
| GET | `/api/org/rollup` | - | tenant organization rollup: departments in hierarchy order with `direct_assets`, `total_assets`, `direct_open_findings`, `total_open_findings`, `total_critical_findings`, `total_high_findings` (descendants aggregated into ancestors), plus `unassigned` asset/open/critical/high counts; `X-Total-Count` is department count |

## Agent ingest

| Method | Path | Role | Purpose |
|---|---|---|---|
| POST | `/api/agent/heartbeat` | agent | scan progress, CPU/mem, phase, `files_skipped` (auth + `?host_uuid=`) |
| POST | `/api/agent/enroll` | enrollment token | exchange a one-time TTL/host/tenant-scoped token for `agent_id` + derived `agent_key` (public + rate limited; replay/expired/revoked rejected). Tokens can be minted/listed/revoked per tenant via `/api/admin/enrollment-tokens` or the `janus-server agent token` CLI |
| GET | `/api/agent/config` | agent | versioned scan config (HMAC token + `?host_uuid=`); includes `version`, `applied_version`, `updated_at`, `last_error`; `configured:false` means keep local TOML. Always also includes the host tenant's active policy `policy_version` and normalized `denied_algorithms` containment list (independent of `configured`; empty/absent deny list clears prior local containment) used by agents for local `JANUS-CONTAIN-001`/`002` findings and mutation target/diff containment enforcement. When the server has a command signing key, also includes `plugin_registry_version` and `plugins[]` (`name`, `version`, `manifest_toml`, `sha256`, HMAC-SHA256 `signature`) for the host tenant's enabled plugin registry entries, ordered by name; agents verify checksum + signature + TOML parse before applying remote `plugin_commands`, reject invalid updates while keeping the active set, and restore local `plugin_commands` when `plugin_registry_version` is omitted/empty |
| POST | `/api/agent/config-ack` | agent | report applied config `version` or validation `error` (host-bound) |
| GET | `/api/agent/scan-command` | agent | atomically claim queued control verbs (`scan-now`, `scan-target`, `scan-pause`, `scan-resume`, `scan-cancel`, `upgrade`); 204 when none. `upgrade` requests an immediate signed update check/apply (requires agent `auto_update` and tenant update rollout eligibility) |
| POST | `/api/agent/command-ack` | agent | record terminal outcome (`command_id`, `success`, `output`) for a claimed command (host-bound) |
| POST | `/api/agent/diagnostics` | agent | upload diagnostics buffer (auth + `?host_uuid=`) |
| GET | `/api/agent/diagnostics?host_uuid=` | - | read diagnostics buffer (tenant-scoped) |
| GET | `/api/agent/upgrade` | JWT or agent | server version + protocol; pass `?agent_version=&agent_protocol=` for a compatibility advisory (`agent_outdated`, `upgrade_recommended`, `recommended_version`, `reason`). With `JANUS_AGENT_UPDATE_DIR`, returns signed `artifacts` (`os`, `arch`, `sha256`, `size`, `url`) and `auto_upgrade_available:true` in the HMAC-signed manifest. With `?host_uuid=&channel=` the tenant rollout policy gates eligibility (paused/channel mismatch/rollout bucket); ineligible agents get `auto_upgrade_available:false` and no artifacts, and the response includes `rollout_policy` (`channel`, `rollout_percent`, `paused`, `maintenance_start`, `maintenance_end`, `maintenance_open`, `eligible`); outside the maintenance window agents are ineligible. Agents authenticate with `?host_uuid=` + agent token/per-agent headers |
| GET | `/api/agent/upgrade/artifact/{os}/{arch}` | agent | download a configured agent update binary (`linux\|windows`, `amd64\|arm64`; host-bound agent auth + `?host_uuid=`); response carries `X-Checksum-SHA256` matching the signed manifest |

## Observability

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/metrics` | public\* | Prometheus text — request rate/latency, findings, agents, webhooks, DB pool ([GUIDE.md §13](GUIDE.md)). \*Requires `Authorization: Bearer <JANUS_METRICS_TOKEN>` when that env var is set. |
| POST | `/api/ws/ticket` | — | mint a short-lived, single-use WebSocket ticket (bearer JWT in the header) |
| WS | `/api/ws?ticket=<ticket>` | — | real-time events: `telemetry_update`, `finding_status`, `migration_enqueued`, `migration_status`, `policy_switched`, `lab_simulation`; 15 s ping |

---

*This reference is hand-maintained against the route table in `server.go`. When you add or
change a route, update this file (a future OPS-005 OpenAPI spec would automate the check).*
