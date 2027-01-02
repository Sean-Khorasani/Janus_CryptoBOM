# Janus CryptoBOM — Complete Guide

The end-to-end operator guide: what ships, how to deploy it, every setting, what
each user role can do, use cases and production playbooks, crypto-agility and
maturity measurement, migration wave planning, interoperability, and day-2
maintenance.

For a fast install, start with **[QUICKSTART.md](QUICKSTART.md)**. For the
technical/architecture reference, see **[ARCHITECTURE.md](ARCHITECTURE.md)**;
for illustrative reference workflows and sequence diagrams, see
**[CASE_STUDIES.md](CASE_STUDIES.md)**. The public project site lives at
<https://sean-khorasani.github.io/Janus_CryptoBOM/>.

## Contents

1. [What ships (as-built)](#1-what-ships-as-built)
2. [Deployment topologies](#2-deployment-topologies)
3. [Installation playbooks](#3-installation-playbooks)
4. [Settings reference](#4-settings-reference)
5. [Roles & user manual](#5-roles--user-manual)
6. [Platform support](#6-platform-support)
7. [HSM setup](#7-hsm-setup)
8. [Crypto-agility scorecard](#8-crypto-agility-scorecard)
9. [Capability maturity framework](#9-capability-maturity-framework)
10. [Migration wave planning](#10-migration-wave-planning)
11. [Interoperability reference](#11-interoperability-reference)
12. [Use cases & case studies](#12-use-cases--case-studies)
13. [Observability & maintenance](#13-observability--maintenance)
14. [Versioning & release artifacts](#14-versioning--release-artifacts)

---

## 1. What ships (as-built)

Janus CryptoBOM has four components connected by one protobuf contract:

- **Go server** (`janus-server`) — gRPC ingest (:9443) + HTTP/REST/WS API (:8080), PostgreSQL-backed, policy engine, orchestrator, HSM, sandbox simulator.
- **React dashboard** (`ui/`) - static SPA built to `ui/dist`; fourteen tabs (Overview, Crisis Response, CBOM, Compliance, Cases, Organization, Policy Studio, Migrations, Fleet Command, Agility, Analytics, Wave Plans, LLM Analysis, Settings & Admin); header global search (`Ctrl/Cmd+K`) queries tenant-scoped `/api/search` across assets, findings, components and certificates with grouped results and tab navigation; dark mode, accessibility scaffolding with Playwright axe-core critical-flow scans, and a header locale selector (`en`, `fa`, `zh`, `es`) with translated navigation/shell and initial component surfaces (header chrome, Overview metrics/certificate health, scan coverage/evidence freshness, Compliance matrix/exceptions/baselines, CBOM viewer tables/pagination, shared findings table/toolbar/drawer labels, Organization department hierarchy/form, Overview agent status/configuration dialog/crypto graph labels, finding timeline drawer labels, remediation blueprint guidance, Fleet Agent Inventory table/detail drawer labels, Tenant Settings labels, Admin governance/demo/security/setup/data-key/lifecycle/memberships/OIDC/Policy Git/CMDB/LDAP/SAML/KMS/PKI panel labels, Fleet Health/alerts/quarantine panel labels, Agent Update Rollout panel labels, Tenant LLM Configuration panel labels, Migration approvals panel labels, shared step-up form labels, severity badges), persisted selection, RTL layout for Persian, locale-aware `Intl` date/time/relative-time/number/percent/currency formatting and a persisted high-contrast toggle with `prefers-contrast: more` support; severity badges pair localized text with shape icons so severity is not conveyed by color alone (remaining component strings fall back to English incrementally). Served by the server itself when `JANUS_UI_DIR` is set, or by any SPA-capable static server/reverse proxy (for example Arremon).
- **Rust agent** (`janus-agent`) — endpoint scanner + active migration engine; passive by default; CLI `--once`, daemon, `check` (CI gate) and `baseline` (`.janusbaseline` generation) modes.
- **Interceptor** (`janus_interceptor`) — optional OpenSSL hook cdylib.

Delivery formats: portable copy-and-run bundles (server+UI zip, agent zip — Windows
and Linux), native Linux `.deb`/`.rpm` agent packages + server/UI tarballs, Docker
images, and a Helm chart. Release archives intentionally exclude credentials, signing
keys, TLS private keys, databases, logs, and generated endpoint identity/state.

The current capability posture is **Level 3** across most maturity dimensions
(see §9) — suitable for evaluation and controlled deployments. Row-level
multi-tenancy (WP-020) isolates tenant data across reads, the migration write
path, and real-time events. Multi-replica deployments behind a load balancer
share PostgreSQL state, serialize schema migrations with an advisory lock,
store single-use WebSocket tickets and migration-command delivery state in
PostgreSQL, and fan out WebSocket events across replicas via PostgreSQL NOTIFY;
the control plane still needs an external TLS/load-balancing front door for
production and has not yet had an external penetration test.

---

## 2. Deployment topologies

### 2.1 Single-server (Docker Compose)

```
+--------------------------+
|       Docker Host         |
|  janus-server :8080:9443  |
|  janus-agent  (passive)   |
|  postgres      :5432      |
+--------------------------+
```

### 2.2 Distributed HA

```
 Agent Fleet → Load Balancer → [Controller-A, Controller-B, Controller-C]
                                      ↓
                               pgpool-II / pgBouncer
                                      ↓
                          [PostgreSQL Primary → Replica]
```

> Note: replicas share PostgreSQL, command/JWT keys, WebSocket tickets,
> migration-command delivery state and cross-replica WebSocket event fan-out
> (PostgreSQL NOTIFY), and schema migrations acquire a PostgreSQL advisory lock
> so simultaneous startup is safe. Failover is exercised by the Arremon example
> (`examples/janus/` in <https://github.com/Sean-Khorasani/Arremon>) and must
> still be validated in your own environment.

### 2.3 Kubernetes (Helm)

The chart at `deploy/helm/janus/` ships a Deployment (server), DaemonSet (agent),
ConfigMap, Service, Ingress, PostgreSQL StatefulSet, and Secrets.

```bash
helm install janus ./deploy/helm/janus \
  --set server.replicaCount=3 \
  --set postgres.persistence.enabled=true \
  --set ingress.enabled=true \
  --set secrets.commandSigningKey=$(openssl rand -hex 32)
```

For Linux with privileged discovery disabled, use `values-passive-linux.yaml`. The
chart shares one security context between server and agent, so it does not ship an
elevated example (that would over-privilege the server).

---

## 3. Installation playbooks

### 3.1 Portable bundle (no package manager)

Unzip → edit `janus.env` → run the launcher. See the README inside each bundle.
- Server+UI: `run.ps1` / `run.sh` starts the server and serves the bundled dashboard itself (`JANUS_UI_DIR=ui` is set in `janus.env` by default). To separate the UI, set `JANUS_UI_DIR` empty and host `ui/` with any SPA-capable static server or Arremon/nginx.
- Agent: `run.ps1` / `run.sh` renders `janus-agent.toml` from the template on first run, then launches the agent.

### 3.2 Docker Compose

The checked-in `docker-compose.yml` is the canonical local evaluation stack
(and the one Linux CI exercises). Internal ports are HTTP 8080 and gRPC 9443.
A one-shot `janus-secret-init` container writes the command-signing key to a
shared volume, mounted read-only into the server and agent, which receive it via
`JANUS_COMMAND_SIGNING_KEY_FILE`. The demo explicitly sets
`JANUS_ALLOW_INSECURE_GRPC=true` because Docker-network gRPC traffic is
non-loopback; production deployments must use TLS/mTLS instead.

```yaml
services:
  postgres:
    image: postgres:16-alpine
    environment: { POSTGRES_USER: janus, POSTGRES_PASSWORD: janus, POSTGRES_DB: janus }
    healthcheck: { test: ["CMD-SHELL", "pg_isready -U janus -d janus"], interval: 5s, retries: 5 }
  janus-secret-init:
    image: alpine:3.22
    volumes: [command-secret:/run/janus-secrets]
  janus-server:
    build: { context: ., dockerfile: server/Dockerfile }
    ports: ["8080:8080", "9443:9443"]
    environment:
      JANUS_DATABASE_URL: "postgres://janus:janus@postgres:5432/janus?sslmode=disable"
      JANUS_GRPC_ADDR: "0.0.0.0:9443"
      JANUS_HTTP_ADDR: "0.0.0.0:8080"
      JANUS_ALLOW_INSECURE_GRPC: "true"
      JANUS_COMMAND_SIGNING_KEY_FILE: "/run/janus-secrets/command-signing-key"
    volumes: ["command-secret:/run/janus-secrets:ro"]
    depends_on: { postgres: { condition: service_healthy } }
  janus-agent:
    build: { context: ./agent, dockerfile: Dockerfile }
    volumes: ["./:/scan:ro", "agent-data:/data", "command-secret:/run/janus-secrets:ro"]
    environment:
      JANUS_COMMAND_SIGNING_KEY_FILE: "/run/janus-secrets/command-signing-key"
    depends_on: [janus-server]
volumes: { agent-data: , command-secret: }
```

### 3.3 Linux systemd

The packaged base service is the **supported passive profile**. Privileged modes
are opt-in drop-ins under `packaging/systemd/profiles/` (see §6).

```ini
[Unit]
Description=Janus CryptoBOM Endpoint Agent
After=network.target
[Service]
Type=simple
User=janusagent
WorkingDirectory=/var/lib/janus-agent
ExecStart=/usr/local/bin/janus-agent --config /var/lib/janus-agent/janus-agent.toml
Restart=on-failure
RestartSec=10
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
NoNewPrivileges=true
ReadWritePaths=/var/lib/janus-agent/
[Install]
WantedBy=multi-user.target
```

### 3.4 Windows service

The agent is a native Windows service (`--service` registers with the SCM, reports
`RUNNING`/`STOP_PENDING`/`STOPPED`, and shuts down gracefully on STOP), so no
external wrapper is required. Run an elevated PowerShell session to install or
upgrade:

```powershell
# Prepare config and state; state paths should point under ProgramData, e.g.
# cache_path = "C:\\ProgramData\\JanusAgent\\state\\agent.db"
# host_uuid_path = "C:\\ProgramData\\JanusAgent\\state\\host-id"
New-Item -ItemType Directory -Force "$env:ProgramData\JanusAgent\config" | Out-Null
Copy-Item .\janus-agent.toml "$env:ProgramData\JanusAgent\config\janus-agent.toml"

.\scripts\install-agent-windows-service.ps1 `
  -AgentExe "$env:ProgramFiles\Janus CryptoBOM\Agent\janus-agent.exe" -Start
```

Defaults: config `%ProgramData%\JanusAgent\config\janus-agent.toml`, JSON log
`%ProgramData%\JanusAgent\logs\agent.log` (rotates at 10 MiB to `agent.log.1`),
state `%ProgramData%\JanusAgent\state`, and account `NT AUTHORITY\LocalService`.
Pass `-ServiceAccount <account> -ServiceCredential (Get-Credential)` for a custom
service account. The installer restricts `%ProgramData%\JanusAgent` to
SYSTEM/Administrators, grants the service account read-only access to the config
and modify access only on logs/state, configures delayed automatic start, sets
restart recovery actions (5s/15s/60s; counter reset after 24h), and recreates the
service on re-run to upgrade the binary. Uninstall with
`.\scripts\uninstall-agent-windows-service.ps1` (add `-RemoveData` to delete config,
logs and state). `janus-agent --version` works without loading config.

---

## 4. Settings reference

### 4.1 Server environment variables

`JANUS_COMMAND_SIGNING_KEY` is **required** — the server panics if it is unset.
Generate with `openssl rand -hex 32`. Use a different key per environment.

Settings resolve with precedence **environment variable > config file > built-in default**.
The config file (`JANUS_CONFIG_FILE`) is a `KEY=VALUE` file using these same keys; defaults are
the `Default*` constants in `server/internal/config`. A documented template ships at
`server/janus-server.env.example`. Secrets are better supplied via the `*_FILE` variants or real
env vars; if kept in the config file, restrict its permissions.

This precedence applies to **every** setting — including the HSM (`JANUS_HSM_*`) and
command-signing (`JANUS_COMMAND_SIG_*`) settings, which are resolved through the same
env > file > default chain — so a single config file can fully configure the server.

| Variable | Default | Purpose |
|---|---|---|
| `JANUS_CONFIG_FILE` | — | Path to a `KEY=VALUE` config file (env vars override it) |
| **`JANUS_COMMAND_SIGNING_KEY`** | **(required)** | 32-byte hex key for HMAC command signing + agent tokens (also signs JWTs unless `JANUS_JWT_SECRET` is set) |
| `JANUS_JWT_SECRET` | (= command key) | Separate signing key for dashboard session JWTs (AUTH-03); `_FILE` variant supported |
| `JANUS_DATABASE_URL` | `postgres://janus:janus@localhost:5432/janus?sslmode=disable` | PostgreSQL DSN |
| `JANUS_DATABASE_URL_FILE` | - | Path to a file containing the PostgreSQL DSN (preferred over the env value) |
| `JANUS_GRPC_ADDR` | `127.0.0.1:9443` | gRPC listen address |
| `JANUS_HTTP_ADDR` | `127.0.0.1:8080` | HTTP/REST/WS listen address |
| `JANUS_UI_DIR` | — (unset) | Built dashboard directory (`ui/dist`): when set, the HTTP server serves the SPA for non-API GET requests with history fallback, so the server can run standalone. Unset = API/gRPC only; host the UI separately or via a reverse proxy such as Arremon |
| `JANUS_TLS_CERT_FILE` / `JANUS_TLS_KEY_FILE` | — | Enable TLS for gRPC (both required together) |
| `JANUS_CLIENT_CA_FILE` | — | Enable mTLS (client CA; empty allowed for dev) |
| `JANUS_REQUIRE_TLS` | `false` | Fail startup unless gRPC TLS cert+key are configured (AUTH-01) |
| `JANUS_REQUIRE_MTLS` | `false` | Fail startup unless a client CA is configured (implies `JANUS_REQUIRE_TLS`) |
| `JANUS_ALLOW_INSECURE_GRPC` | `false` | Allow plaintext gRPC on a non-loopback bind (local development only; loopback does not require it) |
| `JANUS_DISABLE_AUTH` | `false` | Skip JWT auth (dev only) |
| `JANUS_JWT_TTL` | `24h` | Access-token lifetime / session timeout (Go duration; clamped 5m–720h) |
| `JANUS_STEP_UP_TTL` | `5m` | MFA step-up token lifetime for privileged actions (Go duration; clamped 1m–15m) |
| `JANUS_<ROLE>_PASSWORD` | — | Dev login password for `admin`/`operator`/`viewer` (hashed at startup; no compiled-in defaults) |
| `JANUS_<ROLE>_PASSWORD_HASH` | - | bcrypt hash for a role login (preferred over plaintext) |
| `JANUS_<ROLE>_PASSWORD_FILE` | - | Path to a file holding the role password (keeps plaintext out of process env; hashed at startup) |
| `JANUS_<ROLE>_PASSWORD_HASH_FILE` | - | Path to a file holding the role bcrypt hash (preferred for file-based deployments) |
| `JANUS_<ROLE>_USERNAME` | role name | Override the username for a role login |
| `JANUS_<ROLE>_TENANT` | `default` | Tenant a role login is scoped to (WP-020); rides in the JWT and filters all reads, the migration write path, and WS events. Manage tenants via `GET/POST /api/tenants`; map agents with `janus-server agent enroll --tenant <id>` |
| `JANUS_CORS_ORIGIN` | `http://localhost:5173` | Dashboard origin for CORS |
| `JANUS_API_RATE_LIMIT_PER_MIN` | `600` | Global per-client-IP REST rate limit (OPS-002); `0` disables. Auth endpoints keep a stricter 20/min. Set `JANUS_TRUSTED_PROXIES` behind a reverse proxy so each real client keeps its own budget |
| `api_rate_limit_per_minute` (tenant setting) | `0` (global only) | Per-tenant fixed one-minute REST request quota set in `PUT /api/tenant/settings` (0–100000); limited tenants receive `X-Tenant-RateLimit-Limit`/`Remaining`/`Reset` headers and `429` + `Retry-After` when exhausted, independent of the global per-IP limit (settings cached 15s, store errors fail open) |
| `rate_limit_per_minute` (API token) | `0` (global only) | Per-token fixed one-minute request quota set on token creation or via `PATCH /api/admin/api-tokens/{token_id}` (0–100000); limited tokens return `X-RateLimit-Limit`/`X-RateLimit-Remaining`/`X-RateLimit-Reset` and `429` with `Retry-After` when exhausted, independent of the global per-IP limit |
| `JANUS_TENANT_MAX_INFLIGHT` | `256` | Per-replica, per-tenant simultaneous in-flight HTTP request cap; excess requests fail fast with `429` `code:tenant_concurrency_limit` and `Retry-After: 1` instead of queueing behind slow/wedged requests. `0` (or negative, clamped to `0`) disables. `/api/ws` long-lived WebSockets are exempt. With N replicas cluster-wide capacity scales with N and traffic distribution |
| `JANUS_USER_MAX_INFLIGHT` | `64` | Per-user (scoped by tenant + username) simultaneous in-flight HTTP request cap; excess requests fail fast with `429` `code:user_concurrency_limit` and `Retry-After: 1`. `0` disables. `/api/ws` is exempt |
| `JANUS_TRUSTED_PROXIES` | - | Comma-separated proxy IP/CIDR entries trusted to supply `X-Forwarded-For`. Resolves the effective client IP (right-most untrusted hop, fail-closed on malformed chains) for rate limits, login audit records and request logs; untrusted peers and empty config ignore forwarding headers. Example behind Arremon on loopback: `127.0.0.0/8,::1/128` |
| `JANUS_NOTIFY_SLACK_WEBHOOK_URL` | - | Slack incoming webhook for critical-finding alerts (OPS-003) |
| `JANUS_NOTIFY_SMTP_ADDR` / `_FROM` / `_TO` | — | SMTP `host:port`, sender, comma-separated recipients (all three enable email alerts) |
| `JANUS_NOTIFY_SMTP_USERNAME` / `_PASSWORD` | — | Optional SMTP PLAIN auth |
| `JANUS_NOTIFY_PAGERDUTY_ROUTING_KEY` | — | PagerDuty Events API v2 routing key (enables PagerDuty alerts) |
| `JANUS_NOTIFY_MIN_SEVERITY` | `5` | Minimum severity (1-5) that triggers a notification |

Deployment-level `JANUS_NOTIFY_*` channels are global operator alerts. Tenant-scoped
notification routes (Slack, Teams, generic webhook, email, PagerDuty, Opsgenie) with
severity gates, dedup windows, UTC quiet hours, test sends and persisted retry history are
managed under Fleet Command → Notification Routes or `GET/POST /api/notifications/routes`
(operator/admin; secrets masked on reads). The `splunk_hec` channel POSTs HEC JSON events
(`time`, `host`, optional `index`, `source`, `sourcetype`, and a `janus:crypto:finding`
event) to the validated HEC URL with `Authorization: Splunk <token>`; the write-only
`token`, `index`, `source` and `sourcetype` config keys are masked/preserved on updates.
The `jira` channel POSTs `/rest/api/3/issue` with Basic auth (`config.email` +
masked `api_token`), project key, issue type (default Task), summary and
description; the `servicenow` channel POSTs `/api/now/table/incident` with Basic
auth (`config.username` + masked `password`) and short_description/description/
urgency/impact/category fields. The `elastic` channel POSTs an ECS-style alert
document (`@timestamp`, `event.kind/category/action/dataset/severity/id`,
`rule`, `host`, `message` and a `janus` object) to the validated HTTPS (or
localhost HTTP) target, sending `Authorization: ApiKey <config.api_key>` when an
`api_key` is configured and supporting an optional `dataset` (default
`janus.finding`); `api_key` is masked/preserved on updates. The `sentinel` channel POSTs a
JSON array record (`TimeGenerated`, `FindingId`, `Title`, `Hostname`,
`Algorithm`, `PolicyRule`, `Description`, `Severity`, `SeverityTag`, `DedupKey`)
to the Log Analytics Data Collector endpoint using `Authorization: SharedKey
<workspace_id>:<signature>` (HMAC-SHA256 over the canonical string-to-sign),
`Log-Type` (config `log_type`, default `JanusFindings`), `x-ms-date` and
`time-generated-field: TimeGenerated`; `config.workspace_id` and base64
`config.shared_key` are required, `shared_key` is masked/preserved. The
`qradar` channel POSTs an offense to `<target>/api/siem/offenses` with the
`SEC: <config.sec_token>` header, offense description, severity/magnitude/
credibility/relevance scaled from the finding severity (1-5 → 2-10), source and
event counts; `config.sec_token` is required and masked/preserved. These channels require HTTPS (or localhost HTTP) target
base URLs, validate config, mask targets/secrets on reads and preserve masked
secrets on updates; existing test sends and delivery retries apply.
Failed deliveries retry with exponential backoff
plus jitter up to five attempts and are visible via `/api/notifications/deliveries`. SIEM
webhooks (`/api/webhooks`) are tenant-scoped so findings never broadcast across tenants.
| `JANUS_LOG_LEVEL` | `info` | `debug`/`info`/`warn`/`error` |
| `JANUS_DB_MAX_CONNS` / `JANUS_DB_MIN_CONNS` | `25` / `5` | Pool sizing |
| `JANUS_DB_STATEMENT_TIMEOUT_MS` | `30000` | PostgreSQL `statement_timeout` applied to pooled connections (`0` disables) |
| `JANUS_DB_MAX_CONN_LIFETIME` / `JANUS_DB_MAX_CONN_IDLE_TIME` | `30m` / `5m` | Pool connection ages |
| `JANUS_AGENT_STALL_SECONDS` | `300` | Stalled-agent detection threshold |
| `JANUS_GRPC_MAX_RECV_BYTES` | `33554432` (32 MiB) | gRPC max recv message size |
| `JANUS_GRPC_MAX_CONCURRENT_STREAMS` | `256` | gRPC HTTP/2 concurrent stream cap per connection (`1..65535`; clamped) |
| `JANUS_GRPC_MAX_CONNECTION_IDLE` | `15m` | gRPC keepalive idle connection timeout (`0` disables; negative clamped to 0) |
| `JANUS_GRPC_MAX_CONNECTION_AGE` | `1h` | gRPC maximum connection age before graceful recycle (`0` disables; 30s grace; negative clamped to 0) |
| `JANUS_GRACEFUL_SHUTDOWN_SECONDS` | `30` | Drain window on SIGTERM/SIGINT (clamped 1–300) |
| `JANUS_METRICS_ADDR` | — | Serve `/metrics` on a dedicated listener in addition to the main HTTP server |
| `JANUS_METRICS_TOKEN` | - | When set, `/metrics` requires it as a bearer token; otherwise `/metrics` is open |
| `JANUS_OTLP_ENDPOINT` | - | Enable OTLP/HTTP JSON trace export to this collector URL (e.g. `http://otel-collector:4318/v1/traces`); empty disables tracing |
| `JANUS_TRACES_SAMPLE_RATIO` | `1.0` | Root-span sampling ratio `0..1` (incoming sampled `traceparent` continues its trace; `0` treats as `1.0`) |
| `JANUS_CERT_ALERT_INTERVAL` | `12h` | How often the background worker scans TLS certificates expired or expiring within 90 days and alerts the owning tenant through its notification routes; `0` disables |
| `JANUS_EXPORT_WORKER_INTERVAL` | `2s` | How often the background worker claims pending async export jobs (`POST /api/exports`); `0` disables |
| `JANUS_AGENT_UPDATE_DIR` | - | Directory of signed agent update binaries (`janus-agent-{linux,windows}-{amd64,arm64}[.exe]`); enables `artifacts` in `/api/agent/upgrade` and agent-auth artifact downloads |
| `JANUS_AGENT_UPDATE_VERSION` | server version | Recommended agent version advertised in the signed update manifest |
| `JANUS_AGENT_AUTH_MODE` | `shared` | Agent→server auth: `shared` (legacy) or `per-agent` (per-agent HMAC keys + revocation, WP-029 P1) |
| `JANUS_AGENT_KEY_MASTER` / `_FILE` | — | Master key deriving per-agent keys; required when mode is `per-agent` |
| `JANUS_AGENT_AUTH_WINDOW_SECONDS` | `300` | Per-agent request-token freshness window (replay guard) |
| `JANUS_SECRET_ENCRYPTION_KEY` / `_FILE` | command signing key | KEK for tenant-owned encrypted secrets (tenant LLM, CMDB, PKI, KMS, LDAP, policy-Git secrets). Secrets use per-tenant AES-256-GCM envelope data keys (migration 116 `tenant_data_keys`): DEKs are wrapped by this KEK and ciphertext is `v2:<key_id>:<base64>`; legacy `v1:` ciphertext remains decryptable. `GET /api/admin/tenant-key` shows active key metadata and `POST /api/admin/tenant-key/rotate` rotates the tenant DEK (retired keys stay wrapped so existing ciphertext still decrypts; new writes use the active key, audit `TENANT_DATA_KEY_ROTATE`). Settings & Admin includes a **Tenant Data Encryption Keys** panel (admin-only key history and confirmed rotation; read-only notice for non-admins; wrapped key material is never shown). Set a distinct value in production; changing the KEK itself requires re-entering secrets or a planned re-encryption |
| `JANUS_HSM_MODE` | `software` | HSM backend: `disabled` / `software` (in-process, real ML-DSA) / `pkcs11` (real token, fail-closed) |
| `JANUS_HSM_MODULE_PATH` | — | PKCS#11 module path (`pkcs11` mode) |
| `JANUS_HSM_TOKEN_LABEL` / `JANUS_HSM_SLOT` | — | Token selection by label (preferred) or slot id |
| `JANUS_HSM_PIN` / `JANUS_HSM_PIN_FILE` | — | Token user PIN (file variant preferred) |
| `JANUS_HSM_SIGN_COMMANDS` | `false` | Hold the migration-command signing key in the HSM (HMAC-SHA256 computed in the token) |
| `JANUS_HSM_COMMAND_KEY_LABEL` | `janus-command-signing` | HSM object label for the command key |
| `JANUS_LLM_BASE_URL` | - | Global LLM provider base URL (https; tenant admins can override per tenant via `/api/tenant/llm-config`) |
| `JANUS_LLM_CAPABILITY_MODE` | `analysis_only` | `disabled` / `analysis_only` / `suggest_remediation` — active only when a base URL is set |
| `JANUS_LLM_API_KEY_FILE` | — | Path to a file holding the LLM API key (preferred) |
| `JANUS_LLM_API_KEY_ENV` | `JANUS_LLM_API_KEY` | Env var name holding the LLM API key |
| `JANUS_LLM_MODEL_ANALYSIS` / `JANUS_LLM_MODEL_REMEDIATION` | `gpt-4o-mini` / `gpt-4o` | Models for analysis / remediation |
| `JANUS_LLM_TIMEOUT_SECONDS` | `30` | LLM request timeout (5–300) |
| `JANUS_LLM_MAX_RETRIES` | `2` | LLM retries (0–5) |
| `JANUS_LLM_MAX_CONCURRENT` | `4` | LLM concurrent requests (1-32) |
| `JANUS_LLM_MAX_TOKENS_PER_REQUEST` | `0` (800 output default) | Per-call output token cap |
| `JANUS_LLM_MAX_REQUESTS_PER_MINUTE` | `0` | Per-service request rate limit (0 = unlimited) |
| `JANUS_LLM_MAX_TOKENS_PER_DAY` | `0` | Per-tenant daily token budget enforced before provider calls (0 = unlimited) |
| `JANUS_LLM_MAX_TOKENS_PER_USER_PER_DAY` | `0` | Per-user daily token budget within the tenant (0 = unlimited) |
| `JANUS_LLM_INPUT_COST_PER_MILLION_USD` | `0` | Input token price per million tokens for daily USD cost budgets |
| `JANUS_LLM_OUTPUT_COST_PER_MILLION_USD` | `0` | Output token price per million tokens for daily USD cost budgets |
| `JANUS_LLM_MAX_COST_USD_PER_DAY` | `0` | Per-tenant daily USD budget enforced before provider calls (0 = unlimited; requires token prices) |
| `JANUS_LLM_MAX_COST_USD_PER_USER_PER_DAY` | `0` | Per-creator daily USD budget enforced before provider calls (0 = unlimited; requires token prices) |
| `JANUS_LLM_AIR_GAPPED` | `false` | Restrict the env-configured LLM endpoint to loopback/private/link-local addresses using a local-only HTTP client (fail closed on public resolution/redirects) |
| `JANUS_LLM_PROVIDER_REGION` | — | Operator-declared provider region (`[A-Za-z0-9_.:-]{1,64}`) used for tenant `data_region` enforcement when a tenant LLM config omits `provider_region` |
| `JANUS_LLM_BATCH_WORKER_INTERVAL` | `2s` | Poll interval for the durable LLM batch worker (`<=0` disables; queued items resume on restart) |
| `JANUS_LLM_BATCH_TTL` | `168h` | Retention before completed/expired batch metadata and items are pruned (7 days) |
| `JANUS_WEBHOOK_WORKER_INTERVAL` | `2s` | Poll interval for durable signed webhook delivery/retry/DLQ worker (`<=0` disables; queued deliveries resume on restart) |
| `JANUS_WEBHOOK_RETRY_BASE` | `5s` | Base delay for exponential webhook retry backoff (attempts 1-4, capped at 1h; 5th failure moves to DLQ) |
| `JANUS_REPORT_WORKER_INTERVAL` | `60s` | Poll interval for the tenant scheduled-report delivery worker (`<=0` disables automatic delivery; manual `/run` still works) |
| `JANUS_POLICY_SCHEDULE_WORKER_INTERVAL` | `15s` | Poll interval for the scheduled tenant policy activation worker (`<=0` disables automatic activation) |
| `JANUS_AGENTLESS_WORKER_INTERVAL` | `5s` | Poll interval for the agentless scan worker: enqueues jobs for due scan schedules and executes queued jobs over SSH (`<=0` disables) |
| `JANUS_CRISIS_VERIFY_INTERVAL` | `5m` | Background interval for re-verifying open crisis plans whose non-dismissed actions have never been verified or were last verified longer ago than this interval (actor `crisis-verifier`, audit `CRISIS_PLAN_VERIFY`; `<=0` disables) |
| `JANUS_CRISIS_TRIGGER_INTERVAL` | `1m` | Background interval for evaluating enabled automatic crisis containment trigger rules against open tenant findings (cooldown and active-plan guards apply; actor `crisis-trigger`; creates plans and optionally activates containment; telemetry ingestion also evaluates live rules throttled to 5s per tenant; `<=0` disables the periodic worker) |
| `JANUS_CASE_SLA_INTERVAL` | `5m` | Poll interval for the SOC case SLA escalation worker, which atomically claims overdue open cases (4h per-case cooldown), dispatches priority-mapped alerts through tenant notification routes and audits `CASE_SLA_ESCALATE` (`<=0` disables) |
| `JANUS_CASE_TICKET_SYNC_INTERVAL` | `5m` | Poll interval for the background ITSM ticket sync worker, which leases due case ticket links (`FOR UPDATE SKIP LOCKED`) and refreshes external status/case mapping (`<=0` disables) |

### 4.2 Agent configuration (`janus-agent.toml`)

`command_signing_key` has **no default** - it must be set in shared mode (shared with
the server) and for HMAC-signed migration commands. Prefer
`command_signing_key_file = "/path/to/command-signing.key"` (trailing CR/LF stripped,
relative paths resolved against the config file directory; `JANUS_COMMAND_SIGNING_KEY_FILE`
and `JANUS_COMMAND_SIGNING_KEY` env overrides still take precedence) so the secret is not
embedded in the TOML. In `per-agent` auth mode an enrolled
`agent_id`/`agent_key` (or a one-time `enrollment_token` that produces them at startup)
authenticates agent requests without copying the shared key.
All invasive discovery modes are off by default.

```toml
controller_endpoint = "http://127.0.0.1:9443"
http_controller_endpoint = "http://127.0.0.1:8080"
execution_mode = "passive"          # passive | active
cache_path = "janus-agent.sqlite3"
host_uuid_path = "janus-host-id"
scan_interval_seconds = 900
max_file_bytes = 2097152            # 2 MiB (range 1 KiB–10 GiB)
max_binary_bytes = 16777216         # 16 MiB
max_command_age_seconds = 300       # reject migration commands older than this — replay guard (0 disables)
# command_pqc_fingerprint = "<64-hex>"  # optional ML-DSA trust anchor; must be empty or 64 hex chars
# agent_id / agent_key = per-agent identity (or set enrollment_token[_file] once)
# agent_id  = "<uuid>"                # per-agent identity (WP-029 P1) from `janus-server agent enroll`
# agent_key = "<hex>"                 # per-agent HMAC key; sent to agent endpoints when server is per-agent mode
# enrollment_token_file = "/run/secrets/janus-enroll.token"  # or JANUS_ENROLLMENT_TOKEN (one-time)
# agent_credentials_path = "/var/lib/janus-agent/agent-credentials.json"  # default: beside cache_path
# auto_update = false                 # opt-in signed auto-update (see below)
# update_check_interval_seconds = 21600
# update_channel = "stable"           # update ring/channel matched against the tenant rollout policy
# plugin_signing_key = "<hex>"        # require signed plugin.toml.sig sidecars (SEC-02)

# REQUIRED - no fallback. Generate: openssl rand -hex 32
# On Windows may be a DPAPI blob ("dpapi:" prefix); on Linux prefer a key file.
command_signing_key = "your-32-byte-hex-key"
# Or: command_signing_key_file = "/run/secrets/command-signing.key"

scan_roots = ["."]
exclude_dirs = [".git", "target", "node_modules", "dist", ".venv"]
network_targets = ["127.0.0.1:443"]
plugin_dirs = ["plugins"]
# plugin_signing_key = "<hex>"      # optional: require each plugin.toml to ship a valid
                                    # plugin.toml.sig (HMAC) or refuse to load it (SEC-02)
intercept_mode = "disabled"         # disabled | passive (log) | active (modify ciphers)

# Invasive modes — all default false:
enable_runtime_discovery = false
enable_process_memory_scraping = false   # also requires enable_runtime_discovery
enable_plugin_discovery = false
enable_active_tls_probing = false

[[plugin_commands]]
name = "windows-cng-capabilities"
command = "certutil"
args = ["-csplist"]
timeout_seconds = 20
max_memory_mb = 512
max_cpu_percent = 50

[active]
allowed_services = ["nginx", "apache", "ssh", "java-security", "openssl", "windows-trust-store", "windows-schannel-policy"]
allowed_config_roots = ["."]
backup_dir = ".janus-backups"
```

Agent logging is controlled by `RUST_LOG` (`error|warn|info|debug|trace`; structured JSON lines on stderr). On Linux, provide `JANUS_CACHE_KEY_FILE` (≥32 bytes) for the SQLite cache key rather than relying on the `/etc/machine-id` fallback. mTLS is configured via `tls_client_cert` and `tls_client_key`.

Tenant admins can organize agents into **agent groups** (`/api/fleet/groups`) selected statically by host UUID or dynamically by asset metadata (OS, tags, business service, criticality; all non-empty criteria in a group must match) and attach an optional configuration profile. Effective fleet configuration for `GET /api/fleet/config?host_uuid=` inherits tenant defaults, then matching enabled groups (lower `priority` number wins, highest precedence listed first in `applied_groups`), then the direct agent profile mapping; profile fields only override when non-empty/non-zero. `GET /api/fleet/groups/members?id=` previews the tenant assets currently matching a group. `POST /api/fleet/groups/bulk` applies a bulk action to all current members (`scan-now`, `scan-pause`, `scan-resume`, `scan-cancel`, `upgrade`, `rollback-upgrade`, or `assign-profile` with a tenant profile) with persisted per-agent items and derived progress (`GET /api/fleet/bulk-operations[/{id}]`); `assign-profile` records prior mappings and `POST /api/fleet/bulk-operations/{id}/rollback` restores them when the mapping is unchanged. `upgrade` (and single-agent `POST /api/agents/{id}/commands {"command":"upgrade"}`) delivers a durable `upgrade` control verb that asks the agent to run an immediate signed update check/apply subject to `auto_update` and the tenant rollout policy. `rollback-upgrade` (single-agent or group bulk) restores the `<exe>.prev` binary saved by the last signed update, runs its `--version` health check, re-execs on Unix, removes the failed binary and persists a hold on the rolled-back-from version so automatic updates do not immediately re-apply it (cleared once the server recommends a different version); a backup that fails health check or a missing backup restores/leaves the current binary untouched. The **Fleet Command** tab includes an Agent Groups panel for create/edit/delete, membership preview, bulk rescan, bulk upgrade, bulk rollback-upgrade, profile assignment and rollback. `GET /api/fleet/health` surfaces tenant fleet health alerts (`agent_stalled`, `agent_version_drift`, `agent_command_failures`, `agent_quarantined`); `POST /api/agents/{id}/quarantine` pauses durable agent/migration command delivery until `POST /api/agents/{id}/quarantine/release` and pushes `quarantined`/`quarantine_reason` through `/api/agent/config` so the agent enforces local runtime containment (skips scheduled scans and scan requests, blocks signed update/rollback actions and refuses active mutation commands with an explicit error while still heartbeating/config-polling so release takes effect promptly); `GET /api/agents/{id}/diagnostics/bundle` returns an operator/admin bundle with asset/quarantine/config state and diagnostics logs redacted for bearer tokens, credential/secret key-value pairs, basic-auth URL credentials, private keys, API/user tokens (including `sk-`, GitHub, Slack, AWS and Janus `jn_` tokens), JWTs and email addresses, returning redaction counts without raw values. The Fleet Command tab includes a Fleet Health panel with alert summary, quarantine/release controls and bundle download. Tenant plugin versions are cataloged in the plugin registry (`/api/fleet/plugins`) with name/version uniqueness, command/args and timeout/memory/CPU limits; `GET /api/fleet/plugins/{id}/manifest` renders a deterministic agent-compatible `plugin.toml` plus SHA-256 and HMAC-SHA256 `signature` using the server command signing key (the same HMAC the agent verifies from `plugin.toml.sig` when `plugin_signing_key` is set). Registry entries include a usage-derived health status (`healthy`, `stale` >30d, `no_data`, `disabled`) from `agent-plugin-output` scan components reported by tenant agents. The **Fleet Command** tab includes a Plugin Registry panel to create/edit/delete entries, view health and limits, and preview the deterministic signed manifest (`manifest_toml`, `sha256`, `signature`). Enabled registry entries are also pushed to matching tenant agents through `GET /api/agent/config` as `plugin_registry_version` + signed `plugins[]` (`manifest_toml`, `sha256`, HMAC-SHA256 `signature` under the server command signing key); agents verify checksum, signature and TOML/resource limits with their `command_signing_key` before loading them as plugin commands, fail closed on any mismatch while preserving the previous set, and revert to local `plugin_commands` when the remote version is empty. For hosts that cannot run the agent, Janus provides **agentless SSH scan orchestration**: `GET/POST/DELETE /api/fleet/agentless/credentials` stores tenant SSH credentials (password or private key with optional passphrase) encrypted with tenant envelope encryption and never returns secrets; `GET/POST/DELETE /api/fleet/agentless/targets` registers SSH targets with a required pinned host key fingerprint (`SHA256:<base64>` or 64-hex) and caller-tenant credential; `GET/POST/DELETE /api/fleet/agentless/schedules` schedules periodic scans (`interval_minutes` 5–10080) across target IDs; `POST /api/fleet/agentless/scans {"target_id":...}` queues a run-now job and `GET /api/fleet/agentless/scans[/{id}]` lists jobs with status (`queued`/`running`/`completed`/`failed`), bounded 64 KiB inventory output or sanitized error. The background worker (`JANUS_AGENTLESS_WORKER_INTERVAL`, default 5s) atomically enqueues jobs for due schedules (one per enabled target, `FOR UPDATE SKIP LOCKED`) and claims/executes queued jobs: it decrypts the credential, verifies the target's pinned SSH host key fingerprint before authentication, and runs a fixed read-only POSIX inventory probe (hostname/OS/kernel/OpenSSL/SSH/TLS cert count) with no user input interpolated into the remote command. Jobs, credentials, targets and schedules are included in tenant DSAR export and purge. The **Fleet Command** tab includes an **Agentless SSH Scans** panel to create/edit/delete vaulted credentials (secret left blank on edit preserves the stored secret), pinned-fingerprint targets, schedules with target checkboxes and interval, run-now scans, and inspect queued/completed jobs plus stored output.

Scan-control verbs (`scan-now`, `scan-target`, `scan-pause`, `scan-resume`, `scan-cancel`) are claimed over HTTP every `JANUS_CONTROL_POLL_SECONDS` (default `3`, clamped `1`–`60`) and acknowledged with their outcome, so they take effect within one heartbeat even while a scan is running (cooperative checkpoint). Agent heartbeats are adaptive: `JANUS_HEARTBEAT_IDLE_SECONDS` (default `30`) while idle and `JANUS_HEARTBEAT_ACTIVE_SECONDS` (default `1`) while scanning; the server rate-limits heartbeats per host (120/min, 429 + `Retry-After` on overload) and coalesces unchanged progress rows. Server-side scan config is versioned: the agent validates it, applies it, and reports `version`/errors via `/api/agent/config-ack`; clearing the server config (`DELETE /api/agents/{id}/config`) restores the local `janus-agent.toml`. The same `/api/agent/config` response carries the active tenant policy's `policy_version` and `denied_algorithms` containment list independent of `configured`; agents apply it locally (invalid updates are rejected while keeping the active policy) so `janus-agent check`/local reports emit `JANUS-CONTAIN-001`/`002` findings and the mutation engine refuses commands whose target KEM/signature or newly introduced unified-diff config lines match denied patterns (safe PQC tokens, comments and `!`/`-` cipher exclusions are exempt; deterministic signed recipes are target-checked only). Local `janus-agent.toml` may set `denied_algorithms` and `quarantined` for offline use. `/api/agent/config` also pushes active crisis traffic-blocking rules as `traffic_policy_version` plus `traffic_blocks[]` (`cidr`, `direction` inbound/outbound/both, `protocol` any/tcp/udp, `port` 0=all). Agents validate and normalize rules locally, reconcile the host firewall using Linux `nft` (dedicated `inet janus_crisis` table with input/output drop rules), Windows PowerShell firewall rules in the `JanusCryptoBOM Crisis Traffic Block` group or macOS pf rules in the `com.apple/janus_crisis` anchor (`pfctl -a com.apple/janus_crisis -f -`, cleanup with `-F rules`), record the applied version in a marker beside the cache, skip unchanged or previously failed versions, and clean up rules when the effective policy becomes empty; Linux requires `nft` and appropriate privileges (root/CAP_NET_ADMIN), Windows requires administrator, macOS requires root with PF enabled (`pfctl -e`) and an active anchor reference (default `/etc/pf.conf` `anchor "com.apple/*"` wildcard works), and unsupported platforms log a clear error and retry after a config change or agent restart.

**macOS system crypto collection (experimental).** When the agent runs on macOS it
performs read-only `/usr/bin/security find-certificate -a -p` calls against the
system keychain, system root trust store and default user keychain, plus
`/usr/bin/sw_vers`. Each X.509 certificate becomes a `macos-x509-certificate`
component with public-key (RSA/ECDSA/EdDSA/DSA/ML-DSA OID classification, key
bits) and signature algorithm entries, including weak-key/weak-hash and
classical-quantum-vulnerability cues; `sw_vers` becomes a metadata-only
`macos-os-version` component. Evidence is metadata-only (command target and
output SHA-256), private key blocks/passwords/secrets are never read, parsed or
emitted, and the OS version component does not claim TLS group or PQ capability.
The collector is read-only and requires no elevated privilege; on other
platforms it is a no-op. There is no packaged/signed macOS build or service
manager yet.

Place a `.janusignore` file in a scan root to exclude files/directories from static and side-channel scanning. Each line supports `#` comments, trailing `/` for directories, and `*`/`?` wildcards; patterns without `/` match any path component, while patterns with `/` match paths relative to the root (for example `*.min.js`, `fixtures/`, `**/generated/**`). Inline suppression is also supported in source comments for both static and side-channel scanners: `// janus:ignore` / `janus:ignore-line` skips matches on that line, and `// janus:ignore-next-line` on the preceding line skips matches on the next line (markers must be in comments; string literals are ignored). A `.janusbaseline`
file in a scan root suppresses previously accepted side-channel findings by
stable SHA-256 fingerprint: each non-comment line starts with a 64-hex digest
(optionally prefixed with `sha256:`, text after whitespace/`#` is a note), where
the digest is `SHA-256(relative/path|policy_rule_id|algorithm)` normalized to
forward slashes. Line numbers are excluded so the baseline survives unrelated
edits and rescans; keep the file in version control so suppressions are
auditable. Generate entries with the agent CLI (it ignores any existing
baseline while scanning, so it can be regenerated; `--write` merges new
fingerprints while preserving existing entries/notes and `--replace` rewrites
the file):

```bash
janus-agent baseline ./src             # print generated .janusbaseline entries
janus-agent baseline ./src --write     # merge into ./src/.janusbaseline
janus-agent baseline ./src --replace   # replace ./src/.janusbaseline
```

**Enrollment tokens (per-agent onboarding).** Set `JANUS_AGENT_KEY_MASTER[_FILE]` on the
server (required for `JANUS_AGENT_AUTH_MODE=per-agent`), then mint a single-use,
TTL-bounded, optionally host-bound and tenant/label-scoped token:

```bash
janus-server agent token create --tenant default --label web-01 --ttl 15m [--host-uuid <uuid>]
# prints token_id + token; only the SHA-256 hash is stored server-side
janus-server agent token list
janus-server agent token revoke --id <token_id>
```

Give the token to the new host once via `JANUS_ENROLLMENT_TOKEN`,
`JANUS_ENROLLMENT_TOKEN_FILE`, or `enrollment_token_file`. On first start the agent calls
`POST /api/agent/enroll`, atomically consumes the token, receives its unique derived
`agent_id`/`agent_key` and tenant, and writes them to `agent-credentials.json` beside
`cache_path` (0600 on Unix; state-dir ACL on Windows). Reused, expired, revoked,
host-mismatched, or unknown tokens are rejected. Because the credential is persisted,
remove the one-time token from the host after enrollment. Use `janus-server agent rotate
--id <old_agent_id>` to mint a replacement identity for the same host; the old identity
stays active during the grace period until you run `janus-server agent revoke --id
<old_agent_id> --reason rotated` (or pass `--revoke-old`). `janus-server agent
bulk-enroll --csv hosts.csv` enrolls host_uuid,label,tenant rows directly with the master
key and prints the credentials CSV for secure provisioning.

---

## 5. Roles & user manual

Dashboard logins are env-configured (no compiled-in defaults - login is disabled
until a password or bcrypt hash is set per role). Three roles exist
(`viewer`/`operator`/`admin`). `RequireRole`/`requireWriteRole` enforcement covers
the mutating routes below while read/export paths remain available to any
authenticated user:

| Action | Minimum role |
|---|---|
| Enqueue migrations; update finding status/triage, comments, assignment; create/activate/cancel wave plans | operator |
| PQC CSR generation; HSM operations; LLM analyze/analyze-batch/raw proxy; run the agility-exercise harness | operator |
| Policy authoring/activation, fleet config/profiles, webhooks, retention, compliance exceptions | operator |
| Probe the LLM provider (`/api/llm/test-connection`); release-evidence check; tenant administration; audit verification | admin |
| Everything else - view dashboards/exports, run dry-run simulations | any authenticated user |

> **Remaining hardening:** LDAP/AD directory sync, SAML and custom permission
> groups remain unimplemented (SIEM webhooks, notification routes, fleet
> config/profiles, retention policies, audit-log listing/export, policy
> profiles/activation, readiness scoring, LLM provider/model/budget overrides,
> tenant LLM API keys and OIDC SSO are tenant-scoped; the hash-chain
> verification endpoint remains a global admin check). Scope who may
> authenticate accordingly until directory sync is implemented.

**Passwords, local users & sessions.** Logins start from env-configured bcrypt hashes
(`JANUS_<ROLE>_PASSWORD[_HASH]`, or `_PASSWORD_FILE` / `_PASSWORD_HASH_FILE` to keep plaintext out of the process environment). Admins can additionally manage per-tenant local users through `GET/POST /api/admin/users`, `DELETE /api/admin/users/{username}` and `POST /api/admin/users/{username}/revoke-sessions` (roles `viewer`/`operator`/`admin`, `active`/`disabled`, 12-char password minimum; session revocation invalidates that user's existing JWTs across replicas without changing the password). Local-user logins lock for 15 minutes after 5 failed attempts (login failures and successes are audit-logged). Local users can enable TOTP multi-factor authentication via `POST /api/auth/mfa/enroll`, confirm with `POST /api/auth/mfa/verify` (password + code), and disable with `POST /api/auth/mfa/disable`; once enabled, `/api/auth/login` requires `totp_code`.

**Custom permission groups (scoped RBAC).** Admins can define tenant-scoped
permission groups through `GET/POST /api/admin/permission-groups`,
`GET/PUT/DELETE /api/admin/permission-groups/{group_id}` and list the grant
catalog at `GET /api/admin/permissions` (resources `findings`, `cases`,
`policies`, `fleet`, `inventory`, `notifications`, `reports`, `compliance`,
`risk`, `ai`, `crypto`, `organization`, `settings` with `read`/`write` grants;
names are unique per tenant, permissions are validated/deduplicated/sorted, and
admin routes remain admin-only and cannot be granted). Assign a group to a
local user via `POST /api/admin/users` with `permission_group_id` (empty string
clears it; admin users cannot be assigned groups; group creation/update/deletion
audits `IAM_PERMISSION_GROUP_CREATE`/`UPDATE`/`DELETE`). Login and primary-tenant
switching mint JWTs carrying `pgroup`/`perms`; scoped sessions require the
matching `<resource>:read` or `<resource>:write` grant for their request path
instead of blanket operator/admin power, cannot access admin-only routes even
with forged permission names, and keep self-service auth endpoints. Changing a
user's assignment or a group's permissions revokes affected users' existing
sessions, deleting an assigned group returns `409`, and permission groups are
included in DSAR export/purge. Settings & Admin includes a Permission groups
panel for CRUD and user assignment. API tokens can also be bound to a permission
group via `permission_group_id` on `POST /api/admin/api-tokens` (admin-role
tokens cannot be assigned groups; unknown/cross-tenant ids return `400`): token
verification resolves the group live on every request, so group permission
changes apply immediately, rotation preserves the binding, active (non-revoked)
token assignments block group deletion with `409`, and tokens whose group is
missing fail closed. API tokens also support per-token fixed one-minute request quotas (`rate_limit_per_minute`, 0 = global only) set on `POST /api/admin/api-tokens` or updated with `PATCH /api/admin/api-tokens/{token_id}` (audit `IAM_API_TOKEN_QUOTA_UPDATE`); limited tokens return `X-RateLimit-Limit`/`X-RateLimit-Remaining`/`X-RateLimit-Reset` headers and `429` with `Retry-After` when their window is exhausted, independently of the global per-IP rate limit. Admins can also create OAuth 2.0 client-credentials machine clients via `GET/POST/DELETE /api/admin/oauth-clients` (client secret `jcs_…` shown once and stored hashed, optional role/permission-group binding and `token_ttl_seconds` 60–86400); clients exchange `client_id`/`client_secret` at `POST /api/oauth2/token` (`grant_type=client_credentials`, form/JSON/Basic auth) for a short-lived scoped Bearer JWT, with permission groups resolved live at exchange and optional `scope` narrowed to a subset of the group's permissions.

Permission groups can optionally carry a `department_id` scope (validated
against caller-tenant departments; department-scoped groups may hold
`inventory:read`/`inventory:write`, `findings:read`/`findings:write` and
`cases:read`/`cases:write`; deleting a department referenced by a permission
group returns `409`). Login and tenant-switch JWTs include a `dept` claim,
scoped API tokens resolve the group's department live, and department-scoped
sessions are restricted to the department subtree across `GET /api/assets`,
`GET /api/components`, asset metadata list/get/put/delete/history (moving
metadata outside the subtree is rejected; out-of-scope assets appear as
`404`), asset registry export/import, `GET /api/findings` (restricted to
findings on assets with metadata in the department subtree), finding item
operations `GET /api/findings/{id}/timeline`, `GET/POST
/api/findings/{id}/comments`, `GET/POST /api/findings/{id}/assign` and `PUT
/api/findings/{id}/status` (out-of-scope, unassigned or cross-tenant findings
return `404`), and SOC cases. Department-scoped `GET /api/cases` returns only
cases that link at least one finding and whose every linked finding belongs to
an asset in the department subtree; `POST /api/cases` and `PUT
/api/cases/{case_id}` require at least one in-scope linked finding (out-of-
scope/empty links return `400`); case detail, approval, merge, evidence,
tickets, comments and watchers enforce case scope (out-of-scope, unassigned,
empty or cross-tenant cases return `404`). Case SLA/approval/assignment-rule
config routes and `/api/case-evidence/{evidence_id}` deletes are denied for
department-scoped sessions. Other paths, including bulk updates, saved views,
baselines, overview, analytics, search and host findings routes, are denied;
a stale/missing scope department fails closed with empty lists/`404`s/`403`.
Settings & Admin adds a Department scope selector and column to the Permission
groups panel. Scoping for other non-inventory resources remains future work.

**Break-glass emergency accounts.** Admins can mint short-lived emergency admin
accounts through `POST /api/admin/break-glass` with a required non-empty
`reason` (≤256 chars) and `ttl_minutes` (default 60, range 5-240), returning a
generated `breakglass-…` username and one-time password; only the bcrypt hash is
stored and the plaintext is never logged or returned by list calls. `GET
/api/admin/break-glass` lists caller-tenant records with computed `status`
(`active`/`expired`/`revoked`), expiry and creator; `DELETE
/api/admin/break-glass/{username}` revokes an account, disables its local user,
advances the shared session-revocation cutoff and audits
`IAM_BREAK_GLASS_REVOKE` (cross-tenant or unknown accounts return `404`, already
revoked `409`). Creation audits `IAM_BREAK_GLASS_CREATE`; expired or revoked
accounts cannot log in (`401`) and login audit records `reason=break_glass` for
active accounts. Tokens minted by break-glass logins are capped at the account
`expires_at` instead of the normal JWT TTL. Break-glass metadata is included in
DSAR export/purge, and Settings & Admin exposes create/list/revoke with one-time
password display.

**MFA step-up for privileged actions.** A signed-in local user with TOTP MFA
enabled can mint a short-lived, username/tenant-bound step-up token via `POST
/api/auth/step-up` with `{password, code}` (rate limited; `403` `code:
mfa_required` if MFA is not enabled; `401` on invalid password/code with lockout
counting and `STEP_UP_FAILED` audit; success audits `STEP_UP_GRANTED` and
returns `{step_up_token, expires_at, ttl_seconds}`, TTL from
`JANUS_STEP_UP_TTL`, default `5m`, clamped 1–15m). The `su_…` token uses a
derived signing key separate from session JWTs and is never accepted as a
session bearer token. Pass it in the `X-Janus-Step-Up` header for privileged
actions: `POST /api/tenant/archive`, `POST /api/tenant/restore`, `DELETE
/api/tenant/data`, `POST /api/admin/break-glass`, `DELETE
/api/admin/break-glass/{username}`, active migration enqueue (`POST
/api/migrations/enqueue` with `dry_run:false`) and active remediation apply
(`POST /api/llm/suggestions/{id}/apply` with `dry_run:false`). Missing, invalid,
expired or wrong-user/tenant tokens return `403` with `{"code":
"step_up_required"}`; dry-run operations remain ungated and `disableAuth`
deployments bypass the check. API-token sessions cannot mint step-up tokens.
Settings & Admin shows an inline step-up form after a `step_up_required`
response for tenant archive/restore and break-glass mint/revoke. Active
migrations also pass through the tenant maintenance/blackout window gate,
the ITSM change-ticket gate and the m-of-n command approval policy (see
Migration m-of-n command approvals and ITSM change ticket linkage below).

**Multi-tenant memberships and tenant switcher.** Migration 88 adds
`tenant_memberships` (`username`, `tenant_id`, `role`, `created_by`, timestamps)
for additional tenant access beyond a local user's primary tenant. Tenant
admins manage grants in their own tenant with
`GET/POST /api/admin/tenant-memberships` and `PUT/DELETE
/api/admin/tenant-memberships/{username}` (active existing local users only,
no grants for users whose primary tenant is already the caller tenant, role
`viewer`/`operator`/`admin`, audits `TENANT_MEMBERSHIP_GRANT`/`UPDATE`/`REVOKE`).
`GET /api/auth/memberships` lists the caller's primary tenant plus additional
memberships with `primary`/`current` flags, and `POST /api/auth/switch-tenant`
mints a fresh JWT scoped to an allowed tenant/role for active local-user
sessions only (API tokens/environment sessions rejected `403`, target archived
tenants rejected, audit `TENANT_SWITCH`). The dashboard header shows a
**Switch tenant** selector whenever the signed-in user has more than one
tenant scope; switching stores the new token/role and reloads the dashboard.
Settings & Admin includes a **Tenant Memberships** panel for admins to list
current grants, grant a membership by username/role, change a member's role
inline and revoke memberships (read-only notice for non-admins). Memberships
are included in tenant DSAR export/purge.

An authenticated user can change their own password via `POST /api/auth/change-password` (current password required; 12-char minimum; no
reuse) — the new hash is persisted and supersedes the env hash (or updates the local user), and the change
**invalidates that user's existing tokens**. Session lifetime is the JWT TTL
(`JANUS_JWT_TTL`, default 24h); there is no idle/inactivity timeout.

**Tenant LLM configuration.** Tenant admins can configure a per-tenant LLM
provider and budgets via `GET/PUT/DELETE /api/tenant/llm-config` (admin-only;
schema 67 `tenant_llm_configs`): `enabled`, `capability_mode`, SSRF-validated
`base_url`, write-only `api_key` (AES-256-GCM encrypted with
`JANUS_SECRET_ENCRYPTION_KEY` or the command signing key fallback; blank updates
preserve the stored key), `model_analysis`/`model_remediation`,
`max_requests_per_minute`, `max_tokens_per_request`, `max_tokens_per_day`
(per-tenant daily quota), `max_tokens_per_user_per_day` (per-creator quota),
`input_cost_per_million_usd`/`output_cost_per_million_usd` token prices and
`max_cost_usd_per_day`/`max_cost_usd_per_user_per_day` (tenant-wide and
per-creator daily USD budgets; setting either requires at least one non-zero
price, and cumulative input/output token cost since UTC midnight is checked
before provider calls and fails closed), `air_gapped` (boolean; when true the
base URL must be loopback/private/link-local — http or https, metadata hosts
blocked — an API key becomes optional for local model servers, and the LLM
service uses a local-only HTTP client that rejects any resolved public
address or redirect at dial time),
`provider_region` (optional data-residency region; empty inherits the server
`JANUS_LLM_PROVIDER_REGION`) and `timeout_seconds`. When a tenant sets
`data_region`, `/api/llm/analyze`, `/api/llm/analyze/batch`, `/api/llm/proxy`
and queued batch processing fail closed with `data_residency_mismatch` unless
the effective `provider_region` matches the tenant region (case-insensitive).
Before any provider call the service sums `llm_provenance`
tokens for the tenant and job creator since UTC midnight and fails closed with a
quota error when either configured daily budget is reached (0 = unlimited).
Responses never return the key - only `api_key_configured` and `config_source`
(`env` or `tenant`). When a tenant row exists it overrides the server `JANUS_LLM_*`
settings for `/api/llm/analyze`, `/api/llm/analyze/batch`, the batch worker,
`/api/llm/proxy`, `/api/llm/test-connection` and `/api/llm/status`; a disabled or
undecryptable tenant row fails closed (disabled). Updates/deletes are audited
(`TENANT_LLM_CONFIG_UPDATE`/`TENANT_LLM_CONFIG_DELETE`, no secret material) and
the API key ciphertext is stripped from tenant DSAR exports. Fleet Command exposes
a **Tenant LLM Configuration** panel for these settings.

**Tenant settings.** Each tenant has its own branding, support contacts and
quotas via `GET /api/tenant/settings` (any authenticated user in that tenant)
and `PUT /api/tenant/settings` (admin-only, audit-logged): `display_name`,
`primary_color` (`#RRGGBB`, default `#11845b`), `support_email`,
`support_url` (validated http/https via the SSRF-safe URL policy), and
`max_api_tokens` / `max_local_users` quotas (`0` = unlimited). Setting a quota
causes minting API tokens or creating local users beyond the limit to return
`409 Conflict`; revoking a token or updating an existing user frees/respects
quota accordingly. Settings default when never configured and never cross
tenants. Tenants can also set `legal_hold` with a required
`legal_hold_reason` (≤256 chars; cleared when the hold is released): while
enabled, `DELETE /api/tenant/data` and manual/automatic retention purges are
rejected (`409` and skipped by the retention worker) so investigation or
litigation data cannot be erased until an admin lifts the hold. The hold
state/reason is returned by `GET /api/tenant/settings`, included in DSAR
exports, and recorded in `TENANT_SETTINGS_UPDATE` audit details. Fleet Command
includes a **Tenant Settings** panel for admins to edit data-residency
`data_region` tag, `consent_llm_processing` (when disabled, LLM
analyze/batch/proxy return `403 consent_required`), `consent_binary_analysis`
and `consent_memory_scraping` (when disabled, agent remote-config GET forces
the capability off and config PUT requesting it returns `403
consent_required`), display name, primary
color, support contacts, API-token/local-user quotas and legal hold (reason
required while held); viewers see the same values read-only.

**Agent enrollment tokens.** Admins can create, list and revoke tenant-scoped one-time enrollment tokens via `GET/POST/DELETE /api/admin/enrollment-tokens` in addition to the CLI. `POST` accepts optional `label`, `host_uuid` (binds the token to one host) and `expires_in_minutes` (default 60, max 10080), returns the `jen_…` plaintext once, and stores only its SHA-256 hash; minting requires `JANUS_AGENT_KEY_MASTER[_FILE]`. List responses include a computed `status` and never expose token material. Revoking a token from another tenant returns `404`; audit entries record create/revoke without the raw token.

**OIDC SSO & API tokens.** Admins can configure per-tenant OpenID Connect SSO via
`GET/PUT/DELETE /api/admin/oidc-config` (issuer, client credentials, redirect URI,
scopes, allowed email domains, group claim and admin/operator group mappings).
`GET /api/auth/oidc/login?tenant=…` starts authorization-code + PKCE; the callback
verifies the ID token against the provider JWKS, JIT-provisions a local user on
first login, refreshes role on later logins, and returns a Janus JWT. Client
secrets are masked on reads. SCIM 2.0 provisioning is available under
`/scim/v2` (see below).

**LDAP / Active Directory login and directory sync.** Migration 106 adds
tenant-scoped `tenant_ldap_configs` and `ldap_user_profiles`. Admins configure
via `GET/PUT/DELETE /api/admin/ldap-config` (`enabled`, `url` using `ldaps://`
or localhost/StartTLS-protected `ldap://`, `start_tls`, `bind_dn`,
encrypted/masked/preserved `bind_password`, `base_dn`, `user_filter` containing
`{username}`, attribute defaults `uid`/`mail`/`cn`/`memberOf`, `default_role` and
`group_role_mappings` keyed by group DN or CN). `POST /api/auth/ldap/login`
(`{tenant?, username, password}`) searches with the service account, verifies
the user password by binding as the matched DN, JIT-provisions or updates an
LDAP-managed local user (password hash `!ldap`; existing non-LDAP local accounts
are never overwritten and return `403`), maps the highest matching group role
(`admin` > `operator` > `viewer`, default role fallback), and issues a scoped
Janus JWT with `LOGIN_SUCCESS`/`LOGIN_FAILED` audit reasons (`ldap`,
`ldap_invalid`, `ldap_unavailable`, `ldap_local_conflict`, `account_disabled`).
`POST /api/admin/ldap/sync` (admin) pages directory entries, creates/updates
LDAP users and profiles, skips invalid usernames and local-account collisions,
disables LDAP-managed users missing from the directory (revoking their sessions
and advancing the shared revocation cutoff), records `last_sync_*` counts and
audits `LDAP_SYNC`. LDAP configs/profiles are included in DSAR export (bind
password ciphertext stripped) and purge. Settings & Admin adds an LDAP / Active
Directory panel for config, mapping, save/delete, sync and last-sync
visibility.

**SAML 2.0 SSO.** Migration 107 adds `tenant_saml_configs`,
`saml_auth_states` and `saml_identities`. Admins configure the tenant SAML SP
via `GET/PUT/DELETE /api/admin/saml-config` (`enabled`, `idp_entity_id`,
`idp_sso_url`, `idp_certificate_pem`, `sp_entity_id`, `acs_url`,
`allowed_domains`, `group_attribute`, `admin_group`, `operator_group`,
`email_attribute`, `display_name_attribute`, `default_role`; `GET` returns
`404` when unconfigured; audits `SAML_CONFIG_UPDATE`/`SAML_CONFIG_DELETE`).
`GET /api/auth/saml/login?tenant=…` creates a single-use 10-minute state and
request ID, stores the state hash and redirects (HTTP-Redirect binding) to the
IdP SSO URL with a deflated/base64 `SAMLRequest` and `RelayState`.
`POST /api/auth/saml/acs` (`application/x-www-form-urlencoded` with
`SAMLResponse` and `RelayState`) consumes the state, validates the enveloped
XML signature on the signed Response and/or Assertion against the configured
IdP certificate (goxmldsig), checks status Success, Issuer, Destination,
InResponseTo, SubjectConfirmation recipient/expiry, Conditions NotBefore/
NotOnOrAfter, AudienceRestriction audience, NameID and attributes, applies the
email-domain allowlist, JIT-provisions or refreshes the `!sso` local user via
`saml_identities`, maps roles from admin/operator groups (default-role
fallback) and issues a Janus JWT. Login attempts audit `LOGIN_SUCCESS`/
`LOGIN_FAILED` with reasons (`saml`, `saml_invalid_response`,
`saml_domain_not_allowed`, `saml_account_*`). SAML configs and identities are
included in DSAR export and purged with the tenant. Settings & Admin adds a
**SAML 2.0 single sign-on** panel for configuration and removal. Metadata
publication, SP-signed AuthnRequests, encrypted assertions and single logout
remain future work.

Admins can mint tenant-scoped service-account tokens via
`POST /api/admin/api-tokens` (`name`, `role`, optional `expires_in_hours`) and
rotate active tokens with `POST /api/admin/api-tokens/{token_id}/rotate` (new
plaintext shown once, previous token invalidated, `IAM_API_TOKEN_ROTATE` audit).
The
plaintext `jn_…` token is shown once; only its SHA-256 hash and a display prefix are
stored. Send it as `Authorization: Bearer jn_…`; it acts with its role and tenant
scope on every JWT-protected endpoint, and `GET/DELETE /api/admin/api-tokens` list or
revoke tokens (tenant-scoped, audit-logged).

**SCIM 2.0 provisioning.** SCIM clients (Okta/Entra/Keycloak etc.) provision
users and role membership through `/scim/v2` using a tenant-scoped admin bearer
credential — preferably a dedicated admin-scoped `jn_.` API token
(`POST /api/admin/api-tokens {"name":"idp-scim","role":"admin"}`) sent as
`Authorization: Bearer`. Implemented endpoints: `ServiceProviderConfig`,
`ResourceTypes`, `Schemas`, `Users` (GET list/filter/paginate, POST create,
GET/PUT/PATCH/DELETE by `id`), fixed role `Groups` `admin`/`operator`/`viewer`
(GET/PUT/PATCH membership; fixed role create/delete rejected) and custom
tenant permission `Groups` mapped to the permission-group RBAC store. User
attributes: `userName`, `externalId`, `displayName`, `name.formatted`,
`active`, `emails`, optional `password`; SCIM users default to role `viewer`,
and accounts created without a password use the OIDC-only `!sso` placeholder
so they sign in via SSO. Supported filters are simple `attr eq "value"`
(`userName`, `externalId`, `displayName`, `id`, `active`, `emails.value`);
pagination uses `startIndex` and `count` (max 200). Fixed role group
membership maps to the single-valued role with precedence `admin` >
`operator` > `viewer` (viewer is the default floor; adding a user to
`admin`/`operator` elevates, removing demotes to `viewer`, and viewer
membership is implicit). The last active admin per tenant cannot be
deactivated, deleted or removed from the admin group; tenant user quotas and
self-delete protection apply; all changes are audit-logged as `SCIM_*` without
credential material. Custom groups are created with `POST /scim/v2/Groups`
(`displayName` 1-64 chars maps to the permission group name; optional Janus
extension schema `urn:janus:params:scim:schemas:extension:janus:2.0:Group`
carries `description`, `permissions` subset of the permission catalog
(deduplicated/sorted, default empty) and optional same-tenant `departmentId`
with the same department-scoped permission restrictions as the admin API;
fixed role display names are reserved). `GET /scim/v2/Groups` lists fixed role
groups plus custom groups (filter by `displayName`/`id`); `GET/PUT/PATCH/DELETE
/scim/v2/Groups/{id}` reads, renames or replaces members/extension attributes,
patches `members` (`add`/`replace`/`remove`, including `members[value eq "..."]`),
`displayName`, the full extension object or `...:permissions`,
`...:description`, `...:departmentId`, and deletes unassigned custom groups.
Membership updates assign or clear `local_users.permission_group_id` (admin
users cannot be assigned; changes revoke affected sessions); deleting a custom
group still assigned to users or active API tokens returns `409`; custom group
mutations audit `SCIM_GROUP_CREATE`/`SCIM_GROUP_REPLACE`/`SCIM_GROUP_PATCH`/
`SCIM_GROUP_DELETE`. `POST /scim/v2/Bulk` implements RFC 7644 bulk operations
for `/Users` and `/Groups` (POST/PUT/PATCH/DELETE) with up to 100 operations
and a 1 MiB payload limit (`ServiceProviderConfig` advertises `bulk.supported`
with those limits). Operations execute sequentially against the standard
tenant-scoped handlers with per-operation `status` and optional `response`
body; failures are isolated (partial execution, no rollback) unless
`failOnErrors` stops after the configured number of failed operations. `bulkId`
values on successful POST creates can be referenced as `bulkId:<value>` in
later operation paths and data, and a summary `SCIM_BULK` audit is recorded.
All SCIM routes require the `admin` role and are scoped to the token/session
tenant. LDAP/AD login and directory sync are configured separately via
`/api/auth/ldap/login` and `/api/admin/ldap-config`.

**Tenant data export and deletion (DSAR).** Tenant admins can export a
self-service JSON bundle with `GET /api/tenant/data-export` (attachment,
`Cache-Control: no-store`; secrets such as password/MFA hashes, API/enrollment
token hashes, OIDC client secrets, agent key material, webhook secrets and LLM
API keys are stripped server-side; raw `telemetry_payloads` blobs are
represented by summary metadata) and audit-logged as `TENANT_DATA_EXPORT`.
`DELETE /api/tenant/data?confirm=<tenant_id>` (or body
`{"confirm":"<tenant_id>"}`) atomically purges the caller tenant's operational
data (users, tokens, credentials, assets with cascaded telemetry/findings/
scans/commands, policies, settings, OIDC/SCIM state and integrations), returns
per-table deleted counts and records `TENANT_DATA_PURGE`. The `default` tenant
and tenants under legal hold cannot be purged (`409`); the tenant row is retained with `status="purged"` and
the append-only `audit_logs` trail is kept as the tamper-evident compliance
record so the purge itself remains auditable. Both endpoints require the
`admin` role and are scoped to the caller's tenant. Tenant lifecycle also
supports archiving: `POST /api/tenant/archive` (admin, explicit
`confirm=<tenant_id>` or body) moves a non-default tenant to
`status="archived"` and audits `TENANT_ARCHIVE`; while archived, normal API
calls (including API tokens) return `403` and new local/OIDC logins are
rejected, but `GET /api/tenant/data-export`, `DELETE /api/tenant/data` and
`POST /api/tenant/restore` remain reachable. `POST /api/tenant/restore`
reactivates an archived tenant (`TENANT_RESTORE` audit); purged tenants cannot
be restored, and the default tenant is always active.

**Asset lifecycle metadata.** Operators/admins can organize and retire assets
via `GET/PUT/DELETE /api/assets/metadata/{host_uuid}` and the tenant-scoped
`GET /api/assets/metadata` list (filters: `lifecycle_status`, `criticality`,
`owner`, `business_service`, `tag`, `q`). Metadata fields are `owner`,
`business_service`, `criticality` (`low`/`medium`/`high`/`critical`), free-form
`tags` (trimmed, deduplicated, sorted; max 32), `lifecycle_status`
(`active`/`quarantined`/`decommissioned`) and `decommission_reason`. Reads
default to `criticality=medium`/`lifecycle_status=active`/empty tags; writes
require operator/admin and are tenant-isolated (`404` for assets in another
tenant). Audit entries are `ASSET_METADATA_UPDATE`, `ASSET_DECOMMISSION` when
transitioning into `decommissioned`, and `ASSET_RECOMMISSION` when returning to
an active/quarantined state. Decommissioned assets are excluded from
`/api/overview` fleet counts and readiness scoring, and asset metadata is
included in tenant DSAR exports and purges. Every metadata write records a
snapshot (`updated`) and deleting metadata records a `deleted` snapshot of the
prior values in `asset_metadata_history` (schema 58, cascade-deleted with the
asset and included in tenant DSAR export/purge); viewers can read the latest
200 snapshots newest-first via `GET /api/assets/metadata/{host_uuid}/history`
(caller-tenant asset required, `X-Total-Count`, `no-store`).

**CMDB inventory sync.** Admins configure a tenant-scoped ServiceNow CMDB or
Device42 inventory source through `GET/PUT/DELETE /api/admin/cmdb`:
`provider` (`servicenow`/`device42`), `base_url` (HTTPS or localhost HTTP),
`resource` (ServiceNow table, default `cmdb_ci`; Device42 path, default
`/api/1.0/devices/`), optional ServiceNow `query` (`sysparm_query`),
`username`, encrypted `password` (masked on reads as `password_configured`,
preserved when blank, removable with `clear_password`) and optional
`field_mapping` JSON (`hostname`, `owner`, `business_service`, `criticality`,
`tags` dotted source field paths; provider defaults apply; ServiceNow reference
objects use `display_value` fallback `value`). `POST /api/admin/cmdb/sync`
fetches up to 1,000 records through the SSRF-safe client with Basic auth
(ServiceNow Table API with `sysparm_display_value=all` or Device42 devices
endpoint), matches records to existing caller-tenant assets by hostname or
host UUID case-insensitively, and applies mapped owner/business service/
criticality/tags (tags merge without duplicates, criticality normalizes common
labels/numeric prefixes) through validated metadata writes with history. Up to
8 MiB response bodies are accepted; records without a hostname are skipped and
unknown hosts counted unmatched; no new assets are invented and unchanged
assets are not rewritten (syncs are idempotent). Each sync audits `CMDB_SYNC`
with matched/updated/unmatched/skipped counts and `CMDB_ASSET_UPDATE` per
changed asset, and stores last status/error/counts/timestamp on the config.
Credentials are encrypted at rest, stripped from DSAR exports, and configs are
purged with the tenant. Settings & Admin adds a CMDB inventory sync panel for
config, sync, last-sync visibility and deletion.

**External PKI (HashiCorp Vault issuance / Venafi and Keyfactor inventory).**
Admins configure a tenant-scoped external PKI connector via `GET/PUT/DELETE
/api/admin/pki` with `provider: vault`, `provider: venafi` or `provider:
keyfactor`. For Vault, the configuration carries an HTTPS or localhost-HTTP
`base_url`, safe `mount` path default `pki`, `role`, optional Vault
`namespace`, and encrypted `token` masked as `token_configured`. For Venafi
TLS Protect Cloud, the configuration carries `base_url` (optional, default
`https://api.venafi.cloud`, HTTPS or localhost HTTP) and the API key in the
encrypted `token` field. For Keyfactor Command, `base_url` is required,
`username` is optional (Basic auth username stored in the view, preserved when
blank for the same provider and removable with `clear_username`), and `token`
holds the Basic-auth password when `username` is set or a Bearer token when no
username is configured. Tokens are preserved when blank only for the same
provider, removable with `clear_token`, and switching providers requires
entering the new provider's token. Operators/admins submit a PEM certificate
request to `POST /api/certificates/issue` (`{csr_pem}`) on a Vault
configuration: Janus parses and signature-checks the CSR, calls Vault
`POST /v1/{mount}/sign/{role}` with `X-Vault-Token` (and optional
`X-Vault-Namespace`) through the SSRF-safe client, and verifies the returned
certificate parses and carries the same public key as the CSR before returning
`{certificate, issuing_ca, ca_chain, serial_number, common_name, not_before,
not_after, issued_at}`; Venafi and Keyfactor configurations reject issuance
with `400` because they are inventory-only. Issuance failures or mismatched
public keys record `last_issue_status=error`/`last_issue_error` on the config,
audit `PKI_ISSUE` with success/error and serial/common-name metadata, and
never log the Vault token; config changes audit
`PKI_CONFIG_UPDATE`/`PKI_CONFIG_DELETE`. Tokens and API keys are stripped from
DSAR exports and configs are purged with the tenant. `POST /api/admin/pki/sync`
(admin, optional `{limit}` 1-500 default 200) syncs cached certificate
metadata: for Vault it lists `GET /v1/{mount}/certs?list=true`, fetches each
serial (`GET /v1/{mount}/cert/{serial}`), parses subject/issuer/validity and
revocation; for Venafi it calls `GET /outagedetection/v1/certificates?limit=N`
with the `tppl-api-key` header and maps serial, common name/subject, issuer,
validity timestamps, status/retirement modification date and ID/fingerprint
fallbacks; for Keyfactor it calls
`GET {base_url}/KeyfactorAPI/Certificates` (or `{base_url}/Certificates` when
`base_url` already ends with `/KeyfactorAPI`) with
`PageReturned=1&ReturnLimit=N&includeRevoked=true&includeExpired=true`,
`x-keyfactor-requested-with: APIClient` and Basic or Bearer authorization,
mapping `IssuedCN`/`IssuedDN`/`IssuerDN` (or `CertificateAuthorityName`),
`NotBefore`/`NotAfter`, `SerialNumber`/`Thumbprint`/`Id` fallback,
`CertState`/`CertStateString` revoked status with optional `RevocationDate`.
All three providers deduplicate by serial, atomically replace the tenant's
provider-scoped cache (removing stale serials, never wiping the last good
inventory on failure), record `last_inventory_status`/`error`/`count`/
`synced_at` on the config and audit `PKI_INVENTORY_SYNC` (certificate PEM
content is not fetched for Venafi or Keyfactor). The cached inventory is
readable by authenticated tenant users via `GET /api/pki/certificates`
(`X-Total-Count`, ordered by expiry with unknown expiry last, serial and
provider tie-breakers; optional `limit` 1-500 default 500 and keyset `cursor`
from `X-Next-Cursor` for stable paging), is included in DSAR export/purge, and is
displayed in the Settings & Admin PKI panel with a **Sync PKI inventory**
action; the panel exposes provider selection, Vault signing fields, Keyfactor
username/token fields and the Vault-only CSR issuance form.

**External KMS key inventory (AWS KMS and Vault Transit).** Admins configure
tenant-scoped read-only credentials via `GET/PUT/DELETE /api/admin/kms`.
For AWS KMS (`provider: aws_kms`) they supply `region`, optional `base_url`
for custom endpoints, `access_key_id`, encrypted `secret_access_key` and
optional STS `session_token` masked as `secret_configured`/`session_token_configured`,
preserved when blank and removable with `clear_secret`/`clear_session_token`.
For Vault Transit (`provider: vault_transit`) they supply HTTPS or
localhost-HTTP `base_url`, `mount` (default `transit`), optional Vault
`namespace`, and encrypted `token` masked as `token_configured`, preserved
when blank and removable with `clear_token`; switching providers requires
entering the new provider's credential. `POST /api/admin/kms/sync` (admin,
optional `{limit}` 1-500 default 200) paginates AWS `ListKeys` and calls
`DescribeKey` per key through the SSRF-safe client with each request signed
using AWS Signature Version 4 (service `kms`), or lists Vault Transit keys
(`GET /v1/{mount}/keys?list=true`) and reads each key (`GET
/v1/{mount}/keys/{name}`) with `X-Vault-Token` and optional
`X-Vault-Namespace`. Key metadata is mapped into `tenant_kms_keys` (AWS key
ID/ARN/account/description/manager/state/spec/usage/origin/enabled/multi-region
and dates; Vault key name/type/latest version/usage/creation date), the
tenant's cached keys are atomically replaced (failures preserve the last good
inventory), `last_sync_status`/`error`/`count`/`at` is recorded on the config
and `KMS_INVENTORY_SYNC` is audited. Authenticated tenant users can read the
cached inventory via `GET /api/kms/keys` (`X-Total-Count`, ordered by key ID and
provider; optional `limit` 1-500 default 500 and keyset `cursor` from
`X-Next-Cursor` for stable paging); secrets are stripped from DSAR exports and
configs/keys are purged with the tenant.
Settings & Admin adds an **External KMS key inventory (AWS KMS / Vault
Transit)** panel for provider/config selection, sync, last-sync visibility,
deletion and the synced key table. Keyfactor/Venafi connectors remain future
work.

In the dashboard, opening an agent from **Fleet Command → Agent Inventory**
shows an **Asset Metadata** panel (owner, business service, criticality, comma-
separated tags, lifecycle status, decommission reason) with **Save metadata** /
**Clear metadata** actions and the latest snapshot history. The panel uses the
same tenant-scoped metadata APIs, so operator/admin saves are audited while
viewer attempts surface the server's permission error.

Operators can bulk-manage metadata with the asset registry API:
`GET /api/assets/registry/export` returns the caller tenant's assets with host
identity plus metadata (`X-Total-Count`, `no-store`, audited
`ASSET_REGISTRY_EXPORT`), and `POST /api/assets/registry/import` accepts
`{"dry_run":true|false,"assets":[...]}` (1-1000 entries, operator/admin) where
each entry carries `host_uuid` and optional `owner`, `business_service`,
`criticality`, `tags`, `lifecycle_status` and `decommission_reason`. Import
only updates existing assets in the caller's tenant (unknown/cross-tenant ids
fail as "asset not found in caller tenant"), detects duplicate ids, validates
the whole batch before writing anything and returns per-index `errors` on
failure. Successful responses report `{dry_run,total,changed,applied,unchanged,items}`
(no writes/audits on dry run or when nothing changed); applied changes audit
`ASSET_METADATA_UPDATE`/`ASSET_DECOMMISSION`/`ASSET_RECOMMISSION` with
`source=registry_import` plus an `ASSET_REGISTRY_IMPORT` summary.

**Global search.** `GET /api/search?q=<term>` (viewer and above) searches the
caller's tenant across assets (hostname, UUID, OS, observed IP, DNS name,
owner, business service and tags), findings (title, description, algorithm,
asset ref, policy rule, migration profile), components from each host's latest
scan (name, version, type, path, BOM ref) and TLS certificates (subject,
issuer, target, cipher suite). Substring matching is case-insensitive. `limit`
(1–50, default 20) caps results per category; `type` optionally narrows to
`asset`, `finding`, `component` and/or `certificate`. The response groups hits
by category with `total`; other tenants' records are never included. Schema
migration 66 installs the `pg_trgm` extension and GIN trigram indexes on the
searched asset hostname/UUID/IP/DNS, metadata owner/business-service, finding
title/description/algorithm/rule, latest-scan component name/BOM-ref/path and
TLS certificate subject/issuer/target columns (LIKE metacharacters are escaped,
so `%`/`_` are matched literally). Deployments must allow the standard
`pg_trgm` contrib extension.

**Certificate inventory & expiry alerts.** `GET /api/certificates` lists the
caller tenant's discovered TLS certificates ordered by soonest expiry (unknown
expiry last) with `state` (`expired` < now, `expiring_30d`, `expiring_90d`,
`valid`, `unknown` when `not_after` is absent) and `days_until_expiry`.
Optional filters are `state`, `host_uuid`, free-text `q` (subject, issuer,
target, cipher suite, hostname, certificate/host ids) and `limit`/`offset`
paging; opaque `cursor` enables keyset paging for the default soonest-expiry
order (`cert_id` tie-break, unknown expiry last) with `offset=0`, full pages
return `X-Next-Cursor`, and `X-Total-Count` reports the filtered total on components and findings even without pagination params, and limits above 500 clamp to 500 rather than resetting; components support name/path/BOM/host/scan sort with deterministic tie-breaks and findings support severity/algorithm/asset/rule/date/status/hostname/host sort). A background worker
(`JANUS_CERT_ALERT_INTERVAL`, default 12h; `0` disables) scans certificates
expired or expiring within 90 days across tenants and dispatches alerts through
each tenant's enabled notification routes (dedup/quiet-hours/retry apply):
severity 5 for expired certificates, 4 within 30 days and 3 within 90 days,
with stable finding ids `cert-expiry:<cert_id>:<state>` so repeated scans are
deduplicated per route.

**Trends and scan diffs.** `POST /api/analytics/snapshot` (operator/admin)
records a tenant posture point (fleet/component/finding severity counts, open
migrations, stalled agents, readiness score/breakdown and algorithm
histogram) into `posture_snapshots` (schema 59). `GET /api/analytics/trends`
returns snapshots within `days` (default 30, 1-365) and computes
first-to-last deltas when at least two points exist. `GET
/api/analytics/scan-diff?host_uuid=...` compares two scans (`from`/`to`) or the
host's latest two scans: components are reported as new/removed/changed
(version, algorithms, dependencies, reachability or metadata changes) with an
unchanged count, and finding occurrences as new/resolved/regressed (severity
increase) plus persisting count. All analytics endpoints are tenant-scoped and
viewer-readable except snapshot capture.

**Mitigation, blackout and maintenance windows.** `GET
/api/analytics/mitigation-windows` lists tenant-scoped windows newest-first
(optional RFC3339 `from`/`to` overlap filter and `kind` filter in `annotation`,
`blackout` or `maintenance`, `X-Total-Count`). Operator/admin roles create
windows via `POST /api/analytics/mitigation-windows` (`label` 1-120 chars,
optional `description` <=512 chars, `kind` default `annotation`, `starts_at`/
`ends_at` with `ends_at > starts_at`; audit `MITIGATION_WINDOW_CREATE`) and
delete them via `DELETE /api/analytics/mitigation-windows/{window_id}` (audit
`MITIGATION_WINDOW_DELETE`; tenant-scoped `404`). Migration 80 adds
`mitigation_windows` and migration 113 adds `kind` plus tenant setting
`enforce_maintenance_windows` (default `false`; partial `PUT
/api/tenant/settings` preserves it when omitted, audited in
`TENANT_SETTINGS_UPDATE`). Window kinds and active migration gating:
`annotation` windows are chart overlays only. `blackout` windows always block
active (`dry_run:false`) migration enqueues while active (half-open `[starts_at,
ends_at)` intervals, so a window is inactive at its exact `ends_at`). When
tenant `enforce_maintenance_windows` is enabled, active migrations also
require at least one active `maintenance` window. The gate runs on both manual
`POST /api/migrations/enqueue` with `dry_run:false` and active LLM remediation
apply (`dry_run:false`, manual and autonomous), runs after role/step-up and
tenant-ownership checks and before command signing/persistence, and fails
closed (`503` `code: migration_window_unavailable`) on window/settings lookup
errors. Refusals return `409` with machine-readable `code`
(`migration_blackout_window` or `outside_maintenance_window` on manual enqueue)
and write `MIGRATION_WINDOW_BLOCKED` audit entries; dry-run commands are never
blocked by windows. Migration 80 `mitigation_windows` are included in DSAR
export/purge. The Analytics Mitigation Windows panel selects window `kind` and
shows kind badges, and Tenant Settings includes an admin maintenance-window
enforcement checkbox.

**Migration m-of-n command approvals.** Migration 114 adds
`migration_approval_policies` (per-tenant `required_approvals` 1-10),
`migration_approvals` (one vote per distinct approver per command) and
`migration_transactions` columns `approval_status` (`''` = ungated, `pending`,
`approved`, `rejected`), `approval_required` (threshold snapshotted at enqueue
time) and `requested_by`. By default no policy row exists, so active migration
behavior is unchanged. When an admin configures `PUT
/api/migrations/approval-policy` (`{required_approvals: 1-10}`; `GET` returns
`{required_approvals: 0, configured: false}` when unset; `DELETE` removes the
override and affects only future enqueues; audits
`MIGRATION_APPROVAL_POLICY_UPDATE`/`DELETE`), every subsequent active
(`dry_run:false`) migration command from both `POST /api/migrations/enqueue`
and LLM remediation apply (`dry_run:false`, manual and autonomous) is stored
with `delivery_status='pending_approval'` and `approval_status='pending'`
instead of `'queued'`. `DrainMigrationCommands` only claims `'queued'`
commands and also filters `approval_status NOT IN ('pending','rejected')` as
defense-in-depth, so **unapproved commands are never delivered to agents**.
Policy lookup failures fail closed (`503` `code:
migration_approval_policy_unavailable`) for active enqueues and never affect
dry-run. Approval voting uses `GET /api/migrations/approvals?status=pending|
approved|rejected|all` (default `pending`, `X-Total-Count`, caller-tenant only)
and admin-only `POST /api/migrations/approvals/{command_id}` with
`{decision: approve|reject, note? <=500}`: votes require built-in admin (custom
permission-group sessions never qualify), `approver != requested_by`
(separation from requester), distinct from prior voters and command in
`pending` (violations return `409`, cross-tenant `404`). Reaching
`approval_required` distinct approvals flips `approval_status='approved'` and
`delivery_status='queued'` under a row lock; any `reject` immediately sets
`approval_status='rejected'` and `delivery_status='rejected'` permanently
(non-deliverable). Votes audit `MIGRATION_APPROVE` or `MIGRATION_REJECT` with
approval counts and enqueue audits include `approval_status` and
`approval_required`. Policies and votes are included in DSAR export and
purged in FK-safe order. The Migrations tab adds a **Migration m-of-n
approvals** panel (admin policy config/remove and Approve/Reject with
self-approval/prior-voter notices; non-admins read-only).

**ITSM change ticket linkage.** Migration 118 adds
`migration_transactions.change_ticket` and tenant setting
`require_change_ticket` (default `false`; partial `PUT /api/tenant/settings`
preserves it when omitted and `TENANT_SETTINGS_UPDATE` audits it). Both
`POST /api/migrations/enqueue` and LLM remediation `/apply` accept an optional
`change_ticket` (trimmed; ≤128 chars, no control characters; malformed values
return `400`). When `require_change_ticket` is enabled, every active
(`dry_run:false`) command must carry a non-empty ticket or the enqueue is
refused with `409` `code: migration_change_ticket_required`; tenant settings
lookup errors fail closed (`503` `code: migration_change_ticket_unavailable`);
refusals write `MIGRATION_CHANGE_TICKET_BLOCKED` audits with `source`, `host`
and `reason` (`missing_change_ticket`/`settings_lookup_error`). Dry-run
commands are never gated. The supplied ticket is persisted on the command,
returned by `GET /api/migrations` and in approval views
(`GET /api/migrations/approvals`, vote responses) so approvers can verify the
change record before releasing an m-of-n held command, and appears in
`ENQUEUE_MIGRATION` / `LLM_APPLY_REMEDIATION` audit details as
`change_ticket=...`. Because autonomous LLM remediation cannot supply a
ticket, it fails closed for active applies when the tenant requires one. The
Migration Console accepts an optional change ticket when enqueueing and shows
tickets in row details; the approvals panel shows the linked ticket per
command; Tenant Settings includes the admin checkbox.

**Migration blast-radius preview.** `POST /api/migrations/blast-radius`
(operator/admin, read-only, no audit/side effects) previews the impact of a
bulk migration scope before enqueueing commands or activating a wave. The
request accepts `wave_plan_ids` (max 50), `host_uuids` (max 500) and an
optional `algorithm` filter; at least one scope is required. Selected wave
plans contribute their `asset_ids` (resolved against the caller tenant's
assets; unknown IDs are reported as `missing_host_uuids`) and their
`algorithm_targets` (unless `algorithm` overrides them, matching open finding
algorithms case-insensitively as a substring). The response reports:

- `scope`, `summary`, per-host metadata/criticality/lifecycle/finding/
  in-flight-migration counts, `findings_by_severity` and `algorithms` (open
  findings only; `remediated`, `accepted_risk` and `false_positive` findings
  are excluded);
- `open_migrations`: in-flight non-dry-run commands (pending, locked,
  applying, validating, rolling_back) on scope hosts, with failure/success
  counts; dry-run transactions are ignored;
- selected `waves` and transitive `dependent_waves`; a planned dependent is
  `blocked` when any dependency is not yet `completed`;
- active `blackout`/`maintenance` windows (half-open at request time) and
  tenant policy gates (`required_approvals`, `enforce_maintenance_windows`,
  `require_change_ticket`);
- `warnings` for missing/decommissioned assets, critical assets, blocked
  dependents, in-flight/failed migrations, active blackout/outside-maintenance
  windows, non-actionable selected wave statuses and policy gates;
- `risk_score` (0-100, capped) built from documented `risk_factors`: critical
  findings 10 each (cap 30), high 5 (cap 20), medium 2 (cap 10), low 1
  (cap 5), host breadth 2 per host (cap 20), active critical assets 5 each
  (cap 15), in-flight migrations 5 each (cap 10), failed migrations 2 each
  (cap 10), blocked planned dependents 3 each (cap 10), active blackout +10,
  and outside-maintenance-window +5 when enforced; `risk_level` is `low`
  (<20), `medium` (<45), `high` (<70) or `critical` (>=70).

The Migrations tab adds a **Migration Blast Radius Preview** panel: choose one
or more wave plans, enter additional host UUIDs and/or an algorithm filter, and
review the risk badge/factors, summary cards, warnings, hosts, dependent waves
and open migration commands before scheduling the change.

**Migration command status dashboard.** `GET /api/migrations/status` (any
authenticated role, read-only, tenant-scoped) reports migration command
status: `total`/`active`/`dry_run` transaction counts, active command counts
by `state`, `delivery` status and `approval` status, `in_flight`, an accurate
`stalled` count, up to 100 oldest-updated in-flight active commands (host,
service, state, delivery/approval, requester, `change_ticket`, `stalled`,
age and state age) and up to 20 most recent failed active commands with
`last_error`. A command is flagged `stalled` when its `updated_at` is older
than 900 seconds (reported as `stalled_after_seconds`). Dry-run transactions
are counted only in `total`/`dry_run`; state/delivery/approval maps and lists
describe active (non-dry-run) commands. The Migrations tab adds a **Migration
Command Status** panel with summary cards, state/delivery/approval count
tables, in-flight commands with stalled/on-track badges and recent failures,
plus a manual **Refresh command status** action.

**Crisis response action plans.** Migration 119 adds `crisis_plans` and
`crisis_actions` for scenario-driven incident response. `GET
/api/crisis/scenarios` (any authenticated role) returns the built-in scenario
catalog (`qday_public_key`, `rsa_broken`, `sha1_broken`, `tls_downgrade`) with
affected/safe algorithm patterns, replacement guidance and containment steps;
`POST /api/crisis/assess` (operator/admin, read-only) evaluates either a
built-in `scenario_id` or custom `affected_algorithms` (+ optional `title`)
against the caller tenant's open findings, asset metadata, active migration
commands and remediation suggestions. `POST /api/crisis/drills` runs the same
assessment as a tabletop drill, stores the report in tenant drill history and
returns readiness checks/gaps (assets, exposure, ownership, action/automation
paths, active policy deny list and enabled notification routing) without
creating plans/commands, sending alerts or changing policy. `GET
/api/crisis/drills` lists recent drills and `GET
/api/crisis/drills/{drill_id}` or `/export` reads/downloads a stored report
(tenant-scoped, export audited). `POST /api/crisis/plans/{plan_id}/narrative`
generates an advisory narrative for a saved plan using the configured tenant
LLM when available (or a deterministic fallback) with bounded DLP-sanitized
evidence, injection quarantine/detection, strict schema/citation validation,
guardrail metadata and audit; optional audience selection (`executive`
default, `technical`, `regulatory`) via JSON `{audience}` or `?audience=`
produces audience-specific LLM framing (`crisis-narrative` prompt v1.1) or
deterministic fallback narratives. The output is advisory only, persisted as a
narrative snapshot (`GET /api/crisis/plans/{plan_id}/narratives` and
`GET /api/crisis/narratives/{narrative_id}`), can be manually edited with
validated replacement content and revision snapshots (`PUT
/api/crisis/narratives/{narrative_id}`, `GET
/api/crisis/narratives/{narrative_id}/revisions`, audit
`CRISIS_NARRATIVE_EDIT`, resetting review to `pending_review`), and requires
human review (`POST /api/crisis/narratives/{narrative_id}/review` with
`approved`/`rejected` + optional/required note, audit
`CRISIS_NARRATIVE_REVIEW`). Automatic containment triggers (`/api/crisis/triggers`,
`/{rule_id}`, `/{rule_id}/evaluate`) let operators define tenant rules by
built-in scenario or custom affected algorithms with minimum severity/count
thresholds, cooldown, and optional automatic containment activation. A
background worker evaluates due enabled rules each interval, creates a crisis
plan when thresholds are met, and skips while an active plan already exists for
the scenario; telemetry ingestion also runs live tenant trigger evaluation
after storing a payload (throttled to once per 5 seconds per tenant) so new
matching findings can trigger immediately without waiting for the next worker
tick. Plan verification also correlates tenant wave-plan canary
cohorts: promoted canary hosts add positive evidence, evaluated active waves
attach `pending`, and hosts in rolled-back canary waves are blocked with
`canary_risk`/`last_error` unless the action is dismissed. Plan/action responses
attach computed per-priority SLA timers (`sla_hours`/`sla_due_at`/
`sla_breached` and `progress.sla_breached`) using P0-P3 defaults (critical 4h,
high 24h, medium 72h, low 168h) overridden by matching tenant `case_sla_policies`
resolution hours; `done`/`dismissed` actions are not counted breached. The
same breach count is exposed as `janus_crisis_sla_breached_actions{tenant}` on
`/metrics` with a `JanusCrisisSLABreached` alert/runbook entry. SOC case
ticket sync also propagates resolved/reopened external tickets into linked
crisis actions (`case_id`): resolved marks non-terminal actions done with
`itsm:<provider>` verification and auto-resolves completed plans, while a
reopened resolved case reopens done actions/resolved plans; responses report
`crisis_*` update counts and audit `CRISIS_ACTION_ITSM_SYNC`. The response is the machine-readable
`janus-crisis-plan-v1` assessment: business services ranked by priority with
owners/criticality/finding/automation counts, and prioritized actions
(`P0` immediate ≥75, `P1` high ≥55, `P2` medium ≥35, `P3` low) scored from
business criticality (40/30/20/10), finding severity (35/25/15/8/3) and finding
confidence (up to 5), with explicit `priority_factors`, `target_algorithm` and
`recommended_steps`. Deterministic recipes (`recipes[]` in the scenarios
response) classify matching config findings as `auto` before LLM suggestions:
`nginx.tls_protocols`, `nginx.tls_ciphers`, `apache.tls_protocols`,
`apache.tls_ciphers`, `ssh.sshd_crypto_hardening`, `ssh.pqc_signature_hardening`
(updates/adds `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`,
`CASignatureAlgorithms` and `HostbasedAcceptedAlgorithms` preferring hybrid
`ssh-mldsa44-ed25519`/`ssh-mldsa87-p384` with modern classical fallbacks;
requires sshd supporting those names, with `sshd -t` validation rolling back on
older versions), `java.security_hardening`
(updates/appends `jdk.tls.disabledAlgorithms` and
`jdk.certpath.disabledAlgorithms` in extensionless `java.security` files;
validated locally by properties syntax and applied with a restart-required
reload notice), `openssl.config_hardening` (updates/appends `MinProtocol`,
`CipherString` and `Ciphersuites` in the existing `system_default_sect` section
of `openssl.cnf`/`openssl.conf`; local config syntax validation and
restart-required reload notice) (global `KexAlgorithms`/`Ciphers`/`MACs`/
`HostKeyAlgorithms`/`PubkeyAcceptedAlgorithms` with hybrid PQ KEX, refusing
Match-block partial edits) and `windows.schannel_disable_legacy` (legacy
protocol/cipher disable, TLS 1.2 enable via existing Schannel JSON applier).
`windows.trust_store_certificate` is an operator-initiated `janus-recipe-v1`
recipe for signed Windows trust-store certificate import/rotation: its payload
carries a single validated PEM `certificate_pem`, optional allowed `store` and
optional `replace_thumbprint`; the agent verifies the SHA-1 thumbprint, imports
the certificate, exports/removes the superseded certificate only after backup,
checks post-migration TLS verification and rolls back both changes on failure.
`GET /api/crisis/recipes/manifest` publishes the deterministic recipe catalog
as canonical JSON signed with HMAC-SHA256 using the command signing key
(`janus-recipe-catalog-v1`, `catalog_version`/`sha256`/`signature`, `503` when
unsigned). Recipe payloads are `janus-recipe-v1` JSON documents (or the Schannel JSON
array) stored on actions as `recipe_id`/`recipe_version`/`recipe_title`/
`recipe_summary`/`recipe_payload`; the agent detects recipe payloads instead of
a unified diff and applies them through the same backup → validate → reload →
post-TLS verification → rollback path, failing preconditions before writing and
returning idempotent success for already-compliant configs. Remaining actions
are `auto` only when an approved, validated suggestion has an agent-mutable
patch target; `assisted` when an agent-mutable config file needs a reviewed
suggestion or a validated suggestion awaits approval; `manual` for
source/unsupported/rejected changes. Decommissioned assets and non-open
findings are excluded (reported in
`summary.decommissioned_assets_excluded`). `POST /api/crisis/plans` persists a
plan snapshot plus actions (`CRISIS_PLAN_CREATE`); `GET /api/crisis/plans`
(`X-Total-Count`) and `GET /api/crisis/plans/{plan_id}` read plans with progress
counters; `PUT /api/crisis/plans/{plan_id}` updates status
(`active`/`mitigating`/`resolved`, audit `CRISIS_PLAN_STATUS`) and `PUT
/api/crisis/plans/{plan_id}/actions/{action_id}` updates an action status
(`CRISIS_ACTION_STATUS`). `POST /api/crisis/plans/{plan_id}/execute` executes
`auto` actions: recipe actions are enqueued as signed migration commands with
their persisted deterministic payload (audit `CRISIS_RECIPE_ENQUEUE`) and
suggestion-backed actions use the existing suggestion-apply path (`dry_run`
default true; active `dry_run:false` requires `X-Janus-Step-Up`; approval
separation, maintenance/blackout windows, m-of-n approvals and tenant
change-ticket policy all still apply; blocked actions record their reason;
audit `CRISIS_PLAN_EXECUTE`). `POST /api/crisis/plans/{plan_id}/cases` materializes
non-auto actions into SOC cases grouped per business service (50-finding chunks,
priority P0→critical/P1→high/P2→medium/P3→low, queue `incident`, audit
`CRISIS_PLAN_CASES_CREATE`). `POST /api/crisis/plans/{plan_id}/containment/activate`
snapshots the active tenant policy as `previous_policy_version`, creates a
tenant profile `crisis-<plan_id>` copying the active profile with
`denied_algorithms` set to the scenario's affected algorithms merged with the
existing deny list (revision `crisis_containment`), activates it and records
`containment_policy_version`/`containment_activated_by`/`containment_activated_at`
on the plan (audit `CRISIS_CONTAINMENT_ACTIVATE`); matching telemetry
assessments now add critical `JANUS-CONTAIN-001` component and
`JANUS-CONTAIN-002` network findings for denied algorithms/TLS parameters
while safe PQC patterns (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `X25519MLKEM`,
`MLKEM`) are never matched. `POST
/api/crisis/plans/{plan_id}/containment/revert` restores the previous policy
version and clears plan containment state (audit `CRISIS_CONTAINMENT_REVERT`),
refusing `409` when no containment is active, the previous profile is missing,
or the active policy changed externally; activation is refused on resolved
plans or when already active. `GET/PUT /api/crisis/plans/{plan_id}/traffic-blocks` inspects or replaces
operator-defined active traffic-block firewall rules for a plan (max 64;
canonicalized IPv4/IPv6 CIDRs with defaults direction `both`, protocol `any`,
port 0 = all; rejects over-broad prefixes, loopback, link-local, multicast,
unspecified and mapped IPv6 ranges; optional tcp/udp port; audit
`CRISIS_TRAFFIC_BLOCKS_UPDATE`). Rules are staged on the plan and take effect
only while containment is active and the plan is unresolved: the server merges
all tenant active rules into deterministic `traffic_policy_version` +
`traffic_blocks` on `GET /api/agent/config`, and agents apply them to the host
firewall (Linux nftables, Windows firewall group or macOS pf anchor) and remove them when
containment reverts/resolves or rules are cleared. The traffic-blocks view
reports `containment_active` and `effective`. The **Crisis Response** tab's
Active traffic blocking panel renders the policy version, staged/effective
badge and normalized rule table, and gives operators/admins an editor to
add/remove/reset/save rules (inline validation errors keep the draft; resolved
plans show a reopen note instead of the editor). `POST /api/crisis/plans/{plan_id}/verify`
re-checks current tenant findings and linked migration commands: findings
`remediated`/`resolved`/missing close the action as `done` with persisted
`verified_at`/`verified_by`/`verification_note`; `done` actions whose finding
reappears reopen; failed/rolling-back commands mark the action `blocked` with
error detail; pending/applying/validating or succeeded-but-still-open commands
mark it `in_progress`; manual blocked/in-progress statuses are preserved and
dismissed actions are terminal. When every action is `done` or `dismissed`, the
plan auto-resolves (`auto_resolved=true`), with audit `CRISIS_PLAN_VERIFY`;
resolved plans return `409`. `POST /api/crisis/plans/{plan_id}/notify` dispatches
a structured `summary`, `containment` or `verification` alert through the
tenant's notification routes (Slack/Teams/webhook/PagerDuty/Opsgenie/email/
Splunk/Elastic/Sentinel/QRadar/Jira/ServiceNow) with existing severity,
dedup (`crisis-<plan_id>-<event>`), quiet-hours and retry semantics; optional
`route_ids`, `ignore_dedup` and `dry_run` (preview without sending); returns
per-route outcomes/counts and audits `CRISIS_PLAN_NOTIFY`. Plans/actions are
tenant-scoped, included in DSAR export and removed by tenant purge. The
`GET /api/crisis/portfolio` returns a tenant-scoped SQL-aggregated portfolio
(`janus-crisis-portfolio-v1`) of plan/action status, automation, SLA breaches,
linked cases and the top open business services for large-fleet monitoring.
The **Crisis Response** tab provides scenario assessment, containment
checklist, service/action tables, saved plan selection, status changes,
containment activate/revert, dry-run/active execution with step-up, Verify
progress (notes/verifier/progress), Notify responders, case creation, an
Active traffic blocking firewall rule panel and a live portfolio
summary/table. See [CRISIS_RESPONSE.md](CRISIS_RESPONSE.md) for
scenario analysis, requirements and the staged roadmap.

**Risk register.** `GET /api/risk-register` lists tenant risk entries ordered
by descending `score` (`likelihood * impact`, both 1-5) with filters `status`,
`owner`, `min_score` (1-25) and case-insensitive `q`, returning the filtered
count in `X-Total-Count`. Operator/admin roles create entries via
`POST /api/risk-register` (title, category, owner, treatment, optional asset
reference/finding id/review due date; audit `RISK_REGISTER_CREATE`), replace
them via `PUT /api/risk-register/{entry_id}` (audit `RISK_REGISTER_UPDATE`) and
delete them via `DELETE /api/risk-register/{entry_id}` (audit
`RISK_REGISTER_DELETE`); open, in_progress, accepted, mitigated and closed
statuses are tracked per entry. Migration 81 adds `risk_register_entries` and DSAR
export/purge includes the table. The Analytics tab renders a Risk Register panel
with score preview, create form, inline status changes and delete controls for
manager roles.

**Custom dashboards.** `GET/POST /api/dashboards` and
`GET/PUT/DELETE /api/dashboards/{dashboard_id}` store tenant-scoped named
dashboard layouts (migration 82 `custom_dashboards`) with a unique name per
tenant, optional description and up to 30 ordered widgets stored as JSONB.
Widget types are `overview`, `posture_trends`, `remediation`,
`mitigation_windows`, `risk_register`, `findings_by_severity`, `asset_posture`
and `compliance_matrix`; each widget accepts an optional title and `full`/`half`
width (default `full`). Reads are authenticated; writes require operator/admin,
are capped at 50 dashboards per tenant, audit `DASHBOARD_CREATE`/`UPDATE`/
`DELETE`, and participate in DSAR export/purge. The Analytics tab renders a
Custom Dashboards panel for managing layouts.

**SOC cases.** `GET/POST /api/cases` and `GET/PUT/DELETE /api/cases/{case_id}`
manage tenant-scoped security operations cases (migration 83 `soc_cases`) with
title, summary, status (`new`, `triaged`, `in_progress`, `pending_approval`,
`resolved`, `closed`), priority (`low`, `medium`, `high`, `critical`), queue,
assignee, optional RFC3339 SLA `due_at`, linked `finding_ids` (deduped, max 50,
validated against caller-tenant findings) and a computed `overdue` flag for
open cases past due. List supports `status`, `priority`, `queue`, `assignee`,
`overdue=true|false` and `q` filters plus server-side pagination (`limit`
1-200 default 50, `offset` >=0) with `X-Total-Count` (filtered total),
`X-Limit`, `X-Offset` and `X-Next-Offset` headers, ordered by priority, due
time and recency. The **Cases** tab sends `limit`/`offset` to the server and
shows pagination controls (`Showing X–Y of Z`, Previous/Next) for both table
and Kanban views, resetting to the first page when filters change. Reads are
authenticated; writes require operator/admin,
audit `CASE_CREATE`/`UPDATE`/`DELETE`, and cases participate in DSAR
export/purge. The **Cases** tab provides create/edit/delete, inline status
updates, server-side status/priority filters, viewer read-only mode and
overdue indicators, plus a **Table / Kanban** view toggle and **bulk actions**.
The Kanban board groups cases into workflow-status columns (new, triaged,
in_progress, pending_approval, resolved, closed) with priority/queue/assignee,
due/overdue, escalation and approval-progress summary on each card; operators
and admins can move cards by drag-and-drop or an accessible per-card move
selector, while viewers get a read-only board. In the Table view, operators
and admins can select individual cases (or select all visible cases) and apply
a bulk `status`, `priority`, `assignee` or clear-assignee change to up to 100
cases through `POST /api/cases/bulk-update`. The endpoint runs one
`FOR UPDATE` transaction across the requested cases: every ID must exist in
the caller's tenant (and be inside the department subtree for department-scoped
sessions) or the whole batch fails atomically with `404`; entering
`pending_approval` from another status resets prior approval votes/decision
fields while other edits on an already-pending case preserve votes; requests
audit `CASE_BULK_UPDATE` and broadcast tenant WS `case_bulk_updated`. Case JSON
includes `etag` and responses carry `ETag`:
`GET /api/cases/{case_id}` honors `If-None-Match` (`304`) and `PUT`/`DELETE`
accept `If-Match` (`412` on mismatch); mutating requests may also send
`Idempotency-Key` (see the API conventions section in
[API_REFERENCE.md](API_REFERENCE.md)) and all `/api/...` routes also respond
on the `/api/v1/...` alias prefix with `X-Janus-API-Version`. The Cases tab
sends `Idempotency-Key` on create (reusing the key on retry until success)
and `If-Match` on update/status/delete when an ETag is known, reloading the
list on `412`. The background SLA escalation worker
(`JANUS_CASE_SLA_INTERVAL`, default 5m; `0` disables) atomically claims overdue
open cases using each priority's configured escalation cooldown (default 4h)
with `FOR UPDATE SKIP LOCKED`, increments `escalation_count`, records
`escalated_at`, dispatches priority-mapped alerts (`critical`=5, `high`=4,
`medium`=3, `low`=2) through each tenant's enabled notification routes using
finding id `case-sla:<case_id>:<escalation_count>`, and appends
`CASE_SLA_ESCALATE` audit entries. Cases display an `Escalated <n>x` badge when
escalated. Tenant SLA policies (migration 105 `case_sla_policies`) configure
per-priority `resolution_hours` (1-720) and `escalation_cooldown_minutes`
(5-1440): `GET /api/cases/sla-policies` returns all four priorities with
effective defaults (`resolution_hours=0` means automatic due dates are off;
default cooldown 240 minutes), while admins use `PUT
/api/cases/sla-policies/{priority}` to upsert (`CASE_SLA_POLICY_UPDATE` audit)
and `DELETE` to reset (`CASE_SLA_POLICY_DELETE`); `GET .../{priority}` returns
one effective policy. `POST /api/cases` without an explicit `due_at` applies
the matching priority policy (`due_at = now + resolution_hours`, audit details
include `sla_policy=true`); explicit `due_at` values override the policy. SLA
policies are tenant-scoped, included in DSAR export/purge, and shown in the
Cases tab for admin editing (read-only for viewers). Approval workflow:
migration 108 adds `case_approval_policies` (tenant-wide
`required_approvals` 1-5, default 1) and `case_approvals` (one vote per
distinct approver per case with `approve`/`reject` and note).
`GET /api/cases/approval-policy` returns the effective policy
(`required_approvals`, `configured`, `updated_by`/`updated_at`); admins set an
override via `PUT` (`{required_approvals: 1-5}`, audit
`CASE_APPROVAL_POLICY_UPDATE`) and remove it via `DELETE` (`404` when unset,
audit `CASE_APPROVAL_POLICY_DELETE`). `POST /api/cases/{case_id}/approval`
(admin-only, distinct from the case creator and from previous voters) records
one vote for a `pending_approval` case with an optional note: approvals remain
`pending_approval` with `approval_count`/`approval_required` progress until
`required_approvals` distinct admins approve, then set status `resolved` and
`approval_decision=approved`; any rejection immediately sets `in_progress` and
`approval_decision=rejected`. Final decisions record
`approval_by`/`approval_at`/`approval_note`, and every vote audits
`CASE_APPROVE` or `CASE_REJECT` with approval counts (wrong status,
self-approval, duplicate voter and concurrent conflicts return `409`).
Case responses include `approval_count`, `approval_required` and `approvals`
(voter/decision/note/time). Re-entering `pending_approval` clears the previous
decision fields and votes. Approval policies and votes are included in DSAR
export/purge. The Cases tab adds a Case approval chain panel for admin
configuration/reset (read-only for viewers), shows approval progress and
recorded votes on pending cases, and gives admins other than the creator and
prior voters inline approval-note input plus Approve/Reject controls. Tenant
queue assignment rules (migration 110 `case_assignment_rules`, keyed by
tenant+queue with ordered JSONB `assignees`, an atomic round-robin cursor and
updated metadata) are managed via `GET /api/cases/assignment-rules` and
`GET/PUT/DELETE /api/cases/assignment-rules/{queue}` (admin writes; 1-50
deduplicated assignee usernames without whitespace, commas or control chars;
GET returns `404` when unset; audits `CASE_ASSIGNMENT_RULE_UPDATE`/`DELETE`).
When `POST /api/cases` omits `assignee`, the tenant rule for the case queue
atomically selects the next round-robin assignee (audit details include
`assignment_rule=true assignee=<name>`); explicit assignees skip the rule and
do not advance its cursor. `POST /api/cases/{case_id}/auto-assign`
(operator/admin; case scope enforced) assigns the next assignee for the case
queue, returning `409` for closed/merged cases or a queue without a rule and
auditing `CASE_AUTO_ASSIGN`. Assignment rules participate in DSAR export/purge;
assignment-rule config routes are denied for department-scoped sessions. The
Cases tab shows a Case assignment rules panel with admin save/edit/delete
controls (read-only viewer table) and an Auto-assign action on unassigned open
cases. Duplicate cases can be merged via
`POST /api/cases/{case_id}/merge` with `{target_case_id}` (operator/admin,
same tenant, both non-terminal/unmerged): the store transaction locks both
cases with `FOR UPDATE`, unions deduplicated `finding_ids` into the target
(capped at 50), closes the source with `merged_into_case_id`/`merged_at`, and
audits `CASE_MERGE`; the Cases tab offers a merge-target selector/Merge action
on open cases and displays `Merged into …` on closed sources. Migration 90 adds
`case_evidence` for sanitized plain-text evidence notes/links:
`GET/POST /api/cases/{case_id}/evidence` and `DELETE
/api/case-evidence/{evidence_id}` (operator/admin writes, tenant-isolated
`404`s, note content 1-4000 chars allowing newlines/tabs while rejecting other
control chars, link content restricted to valid http/https URLs <=2048 chars,
label <=120; audits `CASE_EVIDENCE_ADD`/`DELETE`; evidence moves to the target
on case merge and is included in DSAR export/purge). The Cases tab Evidence
button opens a per-case panel listing evidence with add/delete controls for
managers and read-only access for viewers, rendering plain text safely.
Migration 109 adds `case_comments` and `case_watchers` for case discussion:
`GET/POST /api/cases/{case_id}/comments` lists/adds plain-text comments
(1-4000 chars, newlines/tabs allowed, other control chars rejected) and
extracts unique `@username` mentions (max 20 per comment; email-like text is
ignored), storing them in the comment's `mentions` array and auditing
`CASE_COMMENT_ADD`; operator/admin writes are required. `GET/POST/DELETE
/api/cases/{case_id}/watchers` lists watchers and (operator/admin) adds or
removes a watcher (`{username}` on POST, `?username=` on DELETE, defaulting to
the caller; 1-120 chars without whitespace/control chars), auditing
`CASE_WATCH_ADD`/`CASE_WATCH_REMOVE`. New comments notify non-actor watchers
(`CASE-WATCH`) and mentioned users (`CASE-MENTION`, overriding watch) through
the tenant's enabled notification routes with priority-mapped severity and
alert IDs `case-comment:<case_id>:<comment_id>:<username>`. Comments move to
the merge target and watchers transfer with deduplication on case merge; both
are included in DSAR export/purge. The Cases tab Discussion button opens a
per-case panel listing comments with mention labels, adding comments and
managing watchers for operators/admins (read-only for viewers).

**ITSM ticket links and status sync.** Migration 97 adds `case_ticket_links`
linking SOC cases to Jira issues or ServiceNow incidents through existing
tenant `jira`/`servicenow` notification routes (route credentials stay on the
notification route; the link stores `provider`, `route_id`, `external_key`,
`external_url`, synced status/category, last-sync error/time and creator).
`GET/POST /api/cases/{case_id}/tickets` list links and (operator/admin) either
create a new ticket from the case (blank `external_key`; Jira issues via
`/rest/api/3/issue` with project/issue type, ServiceNow incidents via
`/api/now/table/incident`) or link an existing ticket key (fetched immediately
to validate and capture status); duplicate links return `409`, cross-tenant or
unknown routes/cases return `404`, and `CASE_TICKET_CREATE`/`CASE_TICKET_LINK`
are audited. `POST /api/cases/{case_id}/tickets/{link_id}/sync` fetches the
current external status (Jira issue `fields.status`/`statusCategory`,
ServiceNow incident `state` by number or sys_id) with the route credentials
through the SSRF-safe client, updates the link status/category/URL/timestamp,
records sync errors on failure (`CASE_TICKET_SYNC` audited with success/error
and case status transition), and applies two-way case status mapping:
resolved/closed external tickets move open `new`/`triaged`/`in_progress` cases
to `resolved`, while a reopened external ticket returns a `resolved` case to
`in_progress`. `DELETE /api/cases/{case_id}/tickets/{link_id}` unlinks
(`CASE_TICKET_UNLINK`); ticket links transfer to the target on case merge
(deduplicated by provider/key) and are included in DSAR export/purge. The
**Cases** tab Tickets button opens a per-case panel to choose a Jira/ServiceNow
route, create/link tickets, view status/links, and push, sync or unlink links
for managers (viewers read-only). `POST
/api/cases/{case_id}/tickets/{link_id}/push` applies the current case status to
the external ticket: Jira resolves the available workflow transitions
(`GET /rest/api/3/issue/{key}/transitions`) and posts the matching target
status transition (`new`→To Do/New/Open/Backlog, `triaged`→In Progress/To Do/Open,
`in_progress`→In Progress, `pending_approval`→In Review/In Progress,
`resolved`→Done/Resolved, `closed`→Closed/Done), while ServiceNow resolves the
incident sys_id by number when needed and PATCHes `state` (new=1, triaged/
in_progress/pending_approval=2, resolved=6, closed=7). Push refreshes link
status/timestamps, records sync errors, audits `CASE_TICKET_PUSH` (success or
failure) and returns `{status:"pushed", case_status, link}`. A background worker
(`JANUS_CASE_TICKET_SYNC_INTERVAL`, default 5m; `0` disables) leases due links
with `FOR UPDATE SKIP LOCKED`, runs the same status sync/case mapping and skips
links synced within the interval. Automatic Jira PR/branch transitions beyond
workflow transitions remain future work.

**Organization hierarchy.** `GET/POST /api/departments` and
`GET/PUT/DELETE /api/departments/{department_id}` manage tenant-scoped
departments (migration 85 `departments`) with unique lowercase `code`,
`name`, optional description, manager, cost center and self-referencing
`parent_id`. Lists are returned depth-first with computed `depth` and
`path` (`Parent / Child`); writes require admin, validate same-tenant parents,
reject cycles and hierarchy deeper than 8 levels, conflict on duplicate codes,
refuse deleting departments that have children (`409`), audit
`DEPARTMENT_CREATE`/`UPDATE`/`DELETE`, and participate in DSAR export/purge.
The **Organization** tab renders a hierarchy table with indented department
names, code/path/manager/cost-center columns, direct/total asset and rolled-up
open-finding counts and an admin create/edit/delete form (read-only for
non-admin roles). Asset metadata accepts an optional `department_id` (validated
against same-tenant departments in `PUT /api/assets/metadata/{host_uuid}` and
registry import; exposed by registry export and filterable via
`department_id` or `unassigned` in the metadata list). `GET /api/org/rollup`
returns department hierarchy entries with direct and descendant-aggregated
asset/open/critical/high finding counts plus an `unassigned` bucket; the
Organization tab displays the asset/finding rollup columns and unassigned
summary. Migration 86 adds `asset_metadata.department_id`.

**Async export jobs.** Beside the synchronous `/api/export/*` endpoints,
`POST /api/exports` with `{"format":"cyclonedx|csv|sarif|siem"}` queues a
tenant-scoped export job (schema 61 `export_jobs`, `202`, audit
`EXPORT_JOB_CREATE`). A background worker
(`JANUS_EXPORT_WORKER_INTERVAL`, default 2s; `0` disables) atomically claims
pending jobs with `FOR UPDATE SKIP LOCKED` (safe across replicas), renders the
artifact through the same export logic, and stores it for 7 days with metadata
(`filename`, `content_type`, `size`); generation failures record `status=failed`
and an error message. Callers can list jobs with `GET /api/exports` and poll
`GET /api/exports/{job_id}`; `GET /api/exports/{job_id}/download` returns the
artifact only when completed (`409` otherwise, `404` for cross-tenant/unknown
jobs, `Cache-Control: no-store`, audit `EXPORT_JOB_DOWNLOAD`). Expired jobs are
pruned by the worker, and job rows are included in tenant DSAR export and purge.

**Scheduled reports and PDF/email delivery.** Tenant-scoped report schedules
(schema 68 `report_schedules`, migration 112 delivery columns, operator/admin)
store a name, format (`json` posture summary, `pdf` A4 executive posture summary
rendered by pure-Go `internal/reportpdf` with readiness/findings/algorithm
breakdowns, `trends` 90-day chronological posture snapshot CSV (up to 1000
points, `janus-posture-trends.csv`, header-only when no snapshots exist),
`compliance` tenant HTML compliance report (`janus-compliance-report.html`,
matching `GET /api/report/compliance` with active compliance exceptions
applied), or the existing `csv`/`sarif`/`cyclonedx`/`siem`/`ocsf`/`cef` export
artifacts), interval (`1..720` hours), delivery channel (`delivery_channel`:
`webhook` default or `email`) and enabled flag. For `webhook` delivery,
`webhook_url` is required and SSRF-validated with optional write-only HMAC
`secret_token` (masked as `has_secret`), and delivery POSTs the report body
with `X-Janus-Event: janus.report`, `X-Janus-Report-Schedule`,
`X-Janus-Report-Format` and `X-Janus-Token`/`X-Janus-Signature`. For `email`
delivery, `route_id` must reference an enabled tenant `email` notification
route configured with `smtp_addr` and `smtp_from` (validated at create/update
and run time), optional `email_to` (comma-separated email addresses, max 20,
deduplicated; empty uses the route's target recipients) overrides recipients,
and `webhook_url` is cleared. Email delivery sends an RFC 5322
`multipart/mixed` message (base64 text body + base64 report attachment named
`janus-posture-summary.pdf`, `janus-posture-summary.json` or the export
filename with its MIME type) via `smtp.SendMail` (STARTTLS/PlainAuth via
`route.Config` `smtp_username`/`smtp_password` using `net/mail` CRLF-safe
headers). SMTP passwords and schedule secrets are redacted from delivery error
text before storage or return. `GET/POST /api/reports/schedules` lists/creates
and `GET/PUT/DELETE /api/reports/schedules/{id}` reads/updates (blank secret
preserves the stored value)/deletes caller-tenant schedules; `POST
/api/reports/schedules/{id}/run` delivers immediately (audit
`REPORT_SCHEDULE_RUN`). The background worker
(`JANUS_REPORT_WORKER_INTERVAL`, default 60s; `0` disables automatic delivery)
atomically claims due schedules across replicas with `FOR UPDATE SKIP LOCKED`,
advances `next_run_at` and delivers via the configured channel. Last run
time/status/error are recorded on the schedule; create/update/delete/run
actions are audit-logged without secret material. PDF is also available for
asynchronous export jobs (`POST /api/exports` `{"format":"pdf"}` producing
`janus-posture-summary.pdf`). The Scheduled reports panel in Analytics &
Reporting lets operators choose format (including PDF) and delivery channel
(signed webhook or email notification route with recipients override), and
existing schedules toggle/run with their channel settings preserved.

`GET /api/analytics/trends?days=&limit=` now also returns `mitigation_windows`
overlapping the requested window (`ListMitigationWindows` with `ends_at >= since`
and `starts_at <= until`, tenant-scoped), and the Posture trends SVG chart draws
overlapping mitigation windows as shaded bands with `<title>` tooltips plus an
accessible text legend.

**Record of Processing Activities (ROPA).** Tenant admins can download a
machine-readable ROPA JSON record from `GET /api/tenant/ropa` (also exposed as
“Download ROPA record” in the Settings & Admin data lifecycle panel). It
summarizes the tenant's data region, retention policy, legal hold, LLM/binary/
memory consent settings, configured LLM provider host/models (never secrets),
processing activities and DSAR endpoints for privacy documentation.

**Audit pack export.** Tenant admins can download a no-store
`janus-audit-pack-v1` JSON bundle from `GET /api/audit-pack` (also exposed as
“Download audit pack” in Settings & Admin's data lifecycle panel). It combines
tenant settings, active policy profile and revisions, overview, up to 1000
findings, framework control results, compliance exceptions, finding baselines,
90-day posture snapshots, audit-chain verification and up to 500 recent audit
logs; the export is audited as `AUDIT_PACK_EXPORT` without secret values.

**SBOM/CBOM import.** Operators/admins can post a CycloneDX JSON
SBOM/CBOM (≤8 MiB, up to 5000 components including nested ones) to
`POST /api/imports/cyclonedx?host_uuid=<id>` or `?source=<label>`; imported
components and `cryptoProperties`-derived algorithm names (for example
`RSA-2048`, `AES-256-GCM`) are stored as a tenant-scoped synthetic asset
through the normal telemetry/component inventory pipeline and audited as
`SBOM_IMPORT`. SPDX 2.x JSON SBOMs use the same identity/limits via
`POST /api/imports/spdx` (packages map to components with purpose/type, PURL
external references, and `DEPENDS_ON`/`DEPENDENCY_OF` dependency edges).
Both import paths assess the synthetic payload under the caller tenant's
active policy profile before storing telemetry (CycloneDX algorithm primitive
maps to policy role and numeric parameter sets to key bits; SPDX packages also
run local advisory checks), so imports produce findings as well as inventory.
This lets CI or external scanners feed inventory without an installed agent.

**Kubernetes manifest import.** Operator/admin `POST /api/imports/kubernetes` accepts single or multi-document YAML/JSON manifests (including `List`, up to 8 MiB / 1000 objects) identified by `?host_uuid=<id>` (cross-tenant `404`) or deterministic `?source=<label>` (`k8s-<hash>`). It scans Ingress TLS annotations and `spec.tls` secret references, ConfigMap crypto config text (skipping sensitive config keys such as passwords/tokens/private keys), and workload container env/args for weak TLS protocol/cipher settings (`TLSv1.0/1.1`, `SSLv2/v3`, `1.0/1.1`, `VersionTLS10/11`, `RC4`, `3DES`, `DES`, `NULL`, `EXPORT`, `MD5`, `anon`), creating synthetic components and deterministic `K8S-TLS-WEAK-PROTOCOL` / `K8S-TLS-WEAK-CIPHER` findings (severity 4, `enable-tls13-hybrid`), then runs the tenant policy profile, inserts telemetry and audits `KUBERNETES_IMPORT`. Kubernetes `Secret` data and unrelated resources are intentionally not parsed or echoed in findings. **PKI certificate import.** Operator/admin `POST /api/imports/pki` accepts a PEM bundle or JSON `{pem?, certificates?[]}` (max 4 MiB / 200 certificates) with the same `?host_uuid=` / deterministic `?source=` identity handling. Private key blocks are rejected rather than ingested; non-certificate blocks are ignored. Parsed X.509 certificates become certificate components with public-key and signature algorithms, and deterministic `PKI-*` findings cover weak key sizes (RSA <2048, ECDSA <256, DSA), quantum-vulnerable keys/signatures, MD5/SHA-1 signatures, expired/not-yet-valid/expiring-soon (<=30 days) validity, and invalid bundled-issuer signatures; findings then flow through the tenant policy profile and telemetry pipeline (audit `PKI_IMPORT`). **Dockerfile build-config import.** Operator/admin `POST /api/imports/dockerfile` accepts raw Dockerfile text or JSON `{dockerfile}` with the same `?host_uuid=` / deterministic `?source=` identity handling. It parses `FROM ... [AS stage]` (one container-image component per stage), `ENV`/`ARG` settings and `ENTRYPOINT`/`CMD` arguments, emitting deterministic `DOCKER-TLS-WEAK-PROTOCOL`, `DOCKER-TLS-WEAK-CIPHER`, `DOCKER-TLS-VERIFY-DISABLED` and `DOCKER-CRYPTO-POLICY-LEGACY` findings (sensitive env keys are skipped and never echoed); findings run through active policy assessment and telemetry insert with audit `DOCKERFILE_IMPORT`. **CloudFormation template import.** Operator/admin `POST /api/imports/cloudformation` accepts a single YAML/JSON CloudFormation template (up to 4 MiB / 1000 resources) with the same `?host_uuid=` / deterministic `?source=` (`cfn-<hash>`) identity handling. It creates a synthetic component per resource and recursively scans resource `Properties` (skipping sensitive keys and `UserData`, never echoing values) for explicit weak TLS protocols/security policies, legacy ELB TLS policy IDs, weak cipher suites (including CBC/SHA1), and classical or undersized KMS/ACM key specs (`KeySpec`/`KeyAlgorithm`). Deterministic `CFN-TLS-WEAK-PROTOCOL`, `CFN-TLS-WEAK-CIPHER`, `CFN-LEGACY-TLS-POLICY`, `CFN-WEAK-KEY-SIZE` and `CFN-QUANTUM-VULNERABLE-KEY` findings (severity 4) run through active policy assessment and telemetry insert with audit `CLOUDFORMATION_IMPORT`. **Terraform plan import.** Operator/admin `POST /api/imports/terraform` accepts Terraform plan JSON (`planned_values.root_module.resources` plus nested child modules, or a simplified `resources` list; max 4 MiB / 1000 resources) with the same `?host_uuid=` / deterministic `?source=` (`tf-<hash>`) identity handling. It creates a component per resource and recursively scans `values` (skipping sensitive keys and never echoing values) for weak TLS protocols/legacy TLS policies, weak ciphers (including CBC/SHA1), disabled certificate verification (`insecure`, `skip_tls_verify`, `verify=false`), and classical/undersized key specs/curves in KMS/ACM/TLS resources; deterministic `TF-*` findings run through active policy assessment and telemetry ingest with audit `TERRAFORM_IMPORT`. **CI workflow import.** Operator/admin `POST /api/imports/ci` accepts a single GitHub Actions workflow (YAML/JSON with a `jobs:` mapping) or GitLab CI pipeline (non-hidden job mappings plus optional global `variables`), up to 1 MiB / 500 jobs, with the same `?host_uuid=<id>` (cross-tenant `404`) or deterministic `?source=<label>` (`ci-<hash>`, optional `?hostname=`) identity handling. It creates a synthetic workflow/global component plus one component per job, scans env/`with` maps and script lines while skipping sensitive keys (never echoing values), and emits deterministic `CI-TLS-WEAK-PROTOCOL`, `CI-TLS-WEAK-CIPHER`, `CI-TLS-VERIFY-DISABLED` and `CI-CRYPTO-POLICY-LEGACY` findings (severity 4, `enable-tls13-hybrid`) for weak TLS versions/ciphers, disabled certificate verification (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `curl -k`/`--insecure`, `wget --no-check-certificate`, `git config http.sslVerify false`, `insecure: true` step inputs, etc.) and `update-crypto-policies --set LEGACY`; findings run through active policy assessment and telemetry insert with audit `CI_IMPORT`. **Cloud KMS/HSM key inventory import.** Operator/admin `POST /api/imports/kms` accepts a JSON inventory (`{provider?, keys:[...]}` or `Keys`/`items`, up to 4 MiB / 1000 keys) with the same `?host_uuid=<id>` (cross-tenant `404`) or deterministic `?source=<label>` (`kms-<hash>`, optional `?hostname=`) identity handling. It accepts normalized or provider-style key records (`id`/`key_id`/`KeyId`/`name`/`arn`, per-key `provider`/`cloud` defaulting to top-level `provider`/`generic`, `key_spec`/`KeySpec`/`algorithm`/`kty` or nested `versionTemplate.algorithm`/`key.kty`, `key_size`/`bits`/`rsa_bits`, `curve`/`crv`, signed-hash hints, `rotation_enabled`/`rotationEnabled`/`rotation.enabled`/`rotationPeriod`, `deletion_protection`/`deletionProtection`, key state and HSM/protection-level signals), dedupes duplicate key refs, and creates `kms-key`/`hsm-key` components (`kms:<provider>:<id>`, language `kms-inventory`) with normalized algorithm metadata. Deterministic `KMS-QUANTUM-VULNERABLE-KEY`, `KMS-WEAK-KEY-SIZE`, `KMS-LEGACY-ALGORITHM` and `KMS-WEAK-SIGNATURE-HASH` findings (severity 4, `pqc-certificate-migration`) cover classical/weak/legacy algorithms and SHA-1/MD5 signature hashes; `KMS-ROTATION-DISABLED` and `KMS-DELETION-PROTECTION-DISABLED` (severity 3, `kms-key-lifecycle`) cover active keys with rotation/deletion protection explicitly disabled (disabled/pending-deletion keys skip lifecycle findings). Findings run through active policy assessment and telemetry insert with audit `KMS_IMPORT`; the response returns format/provider/providers/keys/components/weak_settings/quantum_vulnerable/findings counts. **Container image archive import.** Operator/admin `POST /api/imports/container-image` accepts a Docker save archive (`manifest.json`) or OCI image layout (`oci-layout` + `index.json`) as tar or gzip-compressed tar (max 64 MiB input; bounded archive/decompression/layer/entry/file/package limits) with the same `?host_uuid=<id>` (cross-tenant `404`) or deterministic `?source=<label>` (`img-<hash>`, optional `?hostname=`) identity handling. It creates a `container-image` component per image plus crypto-relevant `container-package` components parsed from Debian `dpkg` status and Alpine `apk` databases, applies layer overlay semantics (`.wh.*` whiteouts, opaque directories and overwritten-file replacement) for effective config/package state, scans image config env/cmd/entrypoint/labels (sensitive env keys skipped and never echoed) and layer crypto configs (`nginx`, Apache, OpenSSH, OpenSSL, Java security, crypto-policies, environment) for weak TLS protocols/ciphers (with `!`/`-` cipher exclusions honored), disabled TLS verification and legacy system crypto policy, and detects baked private key material in any layer without including content. Deterministic `IMAGE-TLS-WEAK-PROTOCOL`, `IMAGE-TLS-WEAK-CIPHER`, `IMAGE-TLS-VERIFY-DISABLED` and `IMAGE-CRYPTO-POLICY-LEGACY` findings (severity 4, `enable-tls13-hybrid`) and `IMAGE-PRIVATE-KEY-MATERIAL` (severity 4, `container-image-secret-removal`) run through active policy assessment and telemetry insert with audit `CONTAINER_IMAGE_IMPORT`; responses return format/archive_format/images/layers/packages/components/weak_settings/findings counts plus truncation flags. **Git/PR diff crypto review import.** Operator/admin `POST /api/imports/git-diff` accepts a unified Git diff (`text/x-diff` or `text/plain`, up to 4 MiB / 200 changed files / 20000 added lines) with optional query metadata `provider` (`github`/`gitlab`/`generic`), `repository`, `change_id`, `title` and the same `?host_uuid=<id>` (cross-tenant `404`) or deterministic `?source=<label>` (`git-<hash>`) identity handling. It creates one `source-file` component per unique non-deleted changed file and scans added lines only (comments and removed lines ignored) for weak TLS protocols/ciphers (honoring negated cipher tokens and CLI flags), disabled TLS verification (env/shell/curl flags plus code patterns such as `InsecureSkipVerify: true`, `rejectUnauthorized: false`, `verify=False`), legacy system crypto policy, weak hash/cipher algorithm usage and ECB mode, undersized RSA key sizes and added private key material (raw line content never echoed). Deterministic `GIT-*` findings run through active policy assessment and telemetry insert with audit `GIT_DIFF_IMPORT`; the response includes per-rule counts and a PR-ready `comment_body` markdown summary for the caller's Git/PR integration to post.

**Keyset cursor pagination.** `GET /api/assets`, `/api/components` and
`/api/findings` support offset paging plus opaque keyset cursors for their
default orderings (`last_seen desc, host_uuid asc`; `scan_finished desc,
host_uuid asc, bom_ref asc, scan_id asc`; and `severity desc, finding_id asc`):
full pages return `X-Next-Cursor` and callers pass it as `cursor` with
`offset=0` (incompatible sort/order or malformed cursors return `400`).
`X-Total-Count` always reports all matching rows, and newer rows inserted
before the cursor do not shift subsequent pages. This is intended for very
large inventories alongside the Fleet Command 50-row paginated table. The
legacy Fleet Command **Host Infrastructure Inventory** table is additionally
window-virtualized (fixed 104px rows, visible range plus 4-row overscan inside a
520px scroll container) and merges incoming agent snapshots through a host-ID
map instead of a quadratic lookup, so scrolling a 10,000-asset inventory keeps
only the visible rows in the DOM; a subtle range line reports `Rendering rows
X-Y of N (virtualized)`.

**Component catalog pagination.** The CBOM component table is server-paginated
in 12-row pages against `GET /api/components`, sending `limit`/`offset`,
search (`name`, `file_path`, `bom_ref`) and name/type/path sort order to the
API and showing the server `X-Total-Count` total. Responses without
`X-Total-Count` fall back to the locally loaded component list.

**Server-side finding baselines.** Operators/admins can register
tenant-scoped baselines via `POST /api/finding-baselines` keyed by normalized
`asset_ref` (line suffix stripped), `policy_rule_id` and `algorithm`, with a
reason and optional `expires_at` or `ttl_hours`; `GET /api/finding-baselines`
reports computed `active`/`expired`/`revoked` status and
`DELETE /api/finding-baselines/{id}` revokes idempotently. Active unrevoked,
unexpired baselines suppress matching findings from `GET /api/findings` and
Overview counts and scoring; pass `include_baselined=true` to inspect them.
Writes are validated, capped, audited (`FINDING_BASELINE_SAVE`/
`FINDING_BASELINE_REVOKE`), included in DSAR export and removed by tenant
purge. The Compliance tab includes a Finding Baselines & Suppression panel
for operators/admins to add baselines with optional TTL and revoke them,
while viewers can inspect the list read-only.

**Finding triage ergonomics.** The findings table is server-paginated in
25-row pages against `GET /api/findings`, sending `limit`/`offset`, search,
severity sort, `min_confidence` and `sla_breached` filters to the API and
showing the server `X-Total-Count` total; responses without `X-Total-Count`
fall back to the locally loaded list. It supports a minimum-confidence filter
(Any/50/70/85%) alongside the confidence rating in the finding drawer, named
saved views of the current search, SLA-breach filter, minimum confidence and
sort order (tenant-shared via `GET/POST /api/findings/views` and
`DELETE /api/findings/views/{id}`, with operator/admin writes, audit events and
a 100-view per-tenant cap; the browser local-storage copy is used as a
fallback when the endpoint is absent) and an undo toast after single-row or
bulk status changes that restores the previous status within 10 seconds
(`data-action="undo-last-triage"`). CSV export uses the active filters (up to
500 findings).

**Dashboard tabs (thirteen):** **Overview** (fleet stats, quantum-readiness score,
stalled agents, crypto-exposure graph), **CBOM** (paginated component catalog +
CycloneDX/CSV/SARIF exports), **Compliance** (NIST/CNSA assessment matrix + finding-baseline management +
exception workflow), **Cases** (SOC case queue with priorities, assignees, SLA
due/overdue indicators, linked tenant findings and create/edit/inline status
controls), **Organization** (hierarchy table for tenant departments/business
units with depth indentation, path/manager/cost-center columns and admin
create/edit/delete form), **Policy Studio** (profile authoring + activation, offline impact preview, revision history/diff and rollback, maker-checker proposals),
**Migrations** (enqueue, simulate, history), **Fleet Command** (agent inventory,
per-agent scan config, diagnostics, tenant settings, rollout policy,
notification routes), **Agility** (crypto-agility scorecard - hardcode index,
blast radius, negotiation coverage), **Analytics** (tenant posture trend
snapshots with readiness/findings/critical/stalled deltas, SVG readiness trend
chart, recent snapshot table, manual snapshot capture, remediation burn-down /
velocity / mean-time-to-remediate and SLA on-time/overdue history
(`GET /api/analytics/remediation`, SVG burn-down chart and daily activity
table), scan-to-scan component/finding diff for a selected host with
new/removed/changed and resolved/regressed items, an operator/admin Mitigation
Windows panel to annotate planned migration/change-freeze windows (also
overlaid as shaded bands on the readiness trend chart), an operator/admin Risk
Register panel with 5x5 scoring/status/treatment tracking, a Custom Dashboards
panel for saved tenant widget layouts (create/edit/delete for manager roles),
and an operator/admin Scheduled reports panel to create, enable/disable, run
now and delete signed-webhook or email-attachment report schedules including
PDF),
**Wave Plans** (phased migration planning
with readiness checklist + dependency ordering), **LLM Analysis** (provider
status, prompt registry metadata + offline injection-defense eval report,
offline prompt dry-run rendering, per-model usage/cost, analysis jobs - provider
calls active only when an LLM provider is configured), and **Settings & Admin** (system health/version, local users with session revocation, and release
checks, local-user CRUD, scoped API-token issue/revoke with one-time plaintext
display, tenant list/create, data lifecycle controls (tenant retention policy
and manual purge with confirmation, legal-hold status, confirmed tenant
archive/restore, DSAR data export and PostgreSQL backup/restore command
reference), security & secret rotation health (`GET /api/admin/security-health`
checks command-signing/JWT/encryption/agent-master keys, TLS/mTLS, metrics
token exposure and LLM key state without returning secret values, with
warnings and a rotation-procedure reference), tenant feature flags
(`GET/PUT /api/tenant/feature-flags` for `llm_analysis`, `scheduled_reports`,
`async_exports` and `scim_provisioning`; disabled features return `403
feature_disabled`), guided setup checklist
(`GET /api/admin/onboarding-status` covering database, secret hygiene,
TLS/mTLS, optional OIDC, enrolled agents and audit-chain verification with
section anchors), demo/sample data seeding (`POST /api/admin/demo-data`,
labelled deterministic sample asset with findings/components for exploration),
OIDC SSO provider configuration,
audit-log filter/verify/export (the admin `GET /api/audit-logs` endpoint accepts
`limit` 1-500 and opaque `cursor` keyset pagination ordered by append sequence
DESC, returning filtered `X-Total-Count` and `X-Next-Cursor` headers),
agent enrollment tokens, documentation/setup links, and tenant-scoped agent
diagnostics download; admin-only sections are hidden with an access notice for
other roles). Fleet Command includes the Tenant Settings,
Tenant LLM Configuration, Agent Update Rollout and Notification Routes panels.
All data shown is scoped to the signed-in user's tenant (WP-020).

**Prompt registry, offline eval and dry-run.** `GET /api/llm/prompts` returns
the versioned prompt families (`finding-verdict`, `remediation-suggestion`, `crisis-narrative`) with
system-prompt SHA-256 hashes and character counts. `GET /api/llm/evals` runs the
checked-in synthetic injection-defense corpus offline and reports deterministic
per-case marker/pass counts plus prompt versions (it explicitly does not
measure live-provider verdict accuracy). Operator/admin `POST
/api/llm/prompts/dry-run` renders the exact system/user messages that would be
sent for an evidence payload (max 64 KiB) and reports `injection_detected` and
markers without calling any provider. Outbound evidence passes a deterministic
DLP guard before provider requests and dry-run rendering: PEM private-key
blocks, bearer tokens, common API-key formats (`sk-…`, AWS access/temporary
keys, GitHub/Slack tokens, Janus `jn_` tokens), JWTs,
`password`/`passphrase`/`secret`/`token`/credential/session `key=value` pairs
and JSON fields, and email addresses are replaced with redaction markers while
preserving JSON structure. The LLM Analysis tab exposes the prompt registry and offline eval in
the **Prompt Registry & Offline Eval** panel.

**Human review and maker-checker apply.** LLM verdict and remediation-suggestion reviews are advisory and audit-logged; applying an approved suggestion (`POST /api/llm/suggestions/{id}/apply`) requires a deterministically validated candidate patch and enforces separation of duties: the reviewer recorded in `reviewed_by` cannot also apply that suggestion (`409` conflict), and approvals without a recorded reviewer are rejected. The LLM Analysis panel hides the apply action for the reviewer and explains that another operator or admin must apply the approved patch.

**Durable LLM analysis batches.** `POST /api/llm/analyze/batch` persists a
tenant-scoped batch and one queued item per finding (schema migration 63:
`llm_batches`/`llm_batch_items`) instead of keeping progress only in process
memory. A background worker (`JANUS_LLM_BATCH_WORKER_INTERVAL`, default 2s,
started on every replica) claims queued items with `FOR UPDATE SKIP LOCKED`,
rebuilds metadata-only evidence server-side, runs the analysis or remediation
pipeline, and records completion/failure; items still queued survive restarts
and replica changes. `GET /api/llm/batches` lists caller-tenant batches and
`GET /api/llm/batches/{id}` returns computed counts, status
(`queued`/`running`/`completed`/`partial`/`failed`/`cancelled`/`cancelling`),
`done`, `jobs` and per-item errors. Operators/admins can
`POST /api/llm/batches/{id}/cancel` (cancels queued/running items and prevents
claims; audited `LLM_BATCH_CANCEL`) or `POST /api/llm/batches/{id}/retry`
(requeues failed items; audited `LLM_BATCH_RETRY`). Batch rows expire after
`JANUS_LLM_BATCH_TTL` (default 7 days) and are pruned by the worker; both
tables are included in tenant DSAR export/purge.

**Policy revision history and dry-run impact preview.** Every tenant-local policy profile write (create/update/import/rollback) appends an immutable snapshot to `tenant_policy_revisions` (schema migration 65); built-in profiles stay read-only with no snapshots. `GET /api/policies/{version}/revisions` lists newest-first revision metadata and SHA-256 digests, `GET /api/policies/{version}/revisions/{id}` returns a snapshot, `GET /api/policies/{version}/diff?from=&to=` (or no parameters for previous vs latest) reports field-level changes, and `POST /api/policies/{version}/rollback` restores a snapshot as a new audited revision (`ROLLBACK_POLICY_PROFILE`). `POST /api/policies/dry-run` accepts an existing `version` or inline `profile` (optional `max_hosts` 1-2000, default 500), re-evaluates each active tenant asset's latest stored telemetry offline under the active and candidate profiles (OSV network lookups skipped; non-policy findings cancel out), and returns current/candidate finding totals, affected hosts, and added/removed/severity-changed findings (samples capped at 50, truncation flagged). Policy Studio exposes **Preview impact**, **History**, **Compare revisions** and **Restore** controls; policy revisions are included in tenant DSAR export/purge. Maker-checker policy proposals are available through `GET/POST /api/policies/{version}/proposals` (pending change requests) and `POST /api/policies/{version}/proposals/{id}/approve|reject`: operators/admins propose `{profile, action, note}` without applying it, a different admin approves or rejects, approval atomically updates the profile and records an `approved` revision, and all actions are audited; proposals are included in DSAR export/purge. Policy activation also supports effective-date scheduling: `POST /api/policies/active` with `{version, effective_at}` stores a pending tenant schedule (`GET /api/policies` reports it); the background policy schedule worker (`JANUS_POLICY_SCHEDULE_WORKER_INTERVAL`, default 15s) atomically promotes due schedules across replicas, audits `APPLY_POLICY_SCHEDULE` and broadcasts `policy_switched`, while an immediate `{version}` activation clears any pending schedule. Policy Studio shows a pending scheduled-activation banner when set and, for non-active profiles, offers a local date/time picker plus **Schedule activation** button. Policy Studio adds a **Policy Change Proposals (Maker-Checker)** panel for selecting a policy version, editing/submitting a proposed profile JSON with a note, and for admins (other than the requester) approving or rejecting pending proposals with inline status updates.

**Git-backed policy sync.** Admins configure a tenant-scoped GitHub or GitLab
policy source with `GET/PUT/DELETE /api/admin/policy-git` (`provider`
`github`/`gitlab`, `repository` `owner/repo`, optional `branch` default `main`,
`path` to the YAML/JSON profile, optional `base_url` for GitHub Enterprise or
self-managed GitLab validated as HTTPS or localhost HTTP, and an optional access
`token`). Tokens are encrypted at rest with the tenant secret key, masked on
reads (`token_configured`), preserved when the token field is omitted/blank, and
removed only with `clear_token:true` or config deletion; config changes audit
`POLICY_GIT_CONFIG_UPDATE`/`DELETE`. `POST /api/admin/policy-git/sync` fetches
the file through the SSRF-safe HTTP client (GitHub contents API with base64
decoding and commit SHA, or GitLab raw file API with content SHA-256), validates
the profile version, and stages a pending maker-checker policy proposal
(`import` when the tenant has no profile for that version, else `update`) with
a Git provenance note; the existing proposals approve/reject endpoints apply or
reject it. Sync records `pending_approval`/`error` status, last error, revision
and proposal id (`GET /api/admin/policy-git`), audits `POLICY_GIT_SYNC`, handles
upstream/parse errors, and enforces the 50-pending-proposal limit. Policy Git
configs are included in DSAR export with ciphertext stripped and purged with the
tenant; Settings & Admin adds a Policy Git sync panel for config, sync,
last-sync visibility and deletion. Optional commit-status write-back
(`write_back_status:true`, `status_context` default `janus/policy-sync`) resolves
the branch head commit (GitHub `GET /repos/{repo}/commits/{branch}`, GitLab
`GET /api/v4/projects/{project}/repository/branches/{branch}`) and posts a commit
status (GitHub `POST /repos/{repo}/statuses/{sha}`, GitLab `POST
/api/v4/projects/{project}/statuses/{sha}`) with `success`/`failure` state and a
short proposal/error description after each sync. Write-back is best-effort:
failures do not fail the policy sync, and the result is returned in the sync
response `writeback` object, stored as `last_writeback_state`/`context`/`sha`/
`error`/`at` on the config and audited as `POLICY_GIT_WRITEBACK`. The Settings &
Admin Policy Git panel exposes the write-back toggle/context and last write-back
metadata. The same tenant-scoped Git credentials (provider/base_url/repository
and encrypted token) power explicit operator/admin PR comment and commit-status
posting: `POST /api/git/pr-comment` posts a markdown `body` to GitHub PR
`change_id` or GitLab MR `change_id` (`repository` optional but must match the
configured repo; `dry_run:true` returns the target URL without contacting the
provider), and `POST /api/git/commit-status` posts `success`/`failure`/`pending`/
`error` (GitLab maps failure/error to `failed`) for a 7-64 hex `commit_sha`
with optional `context` (default configured `status_context`/`janus/policy-sync`)
and `description` (default `Janus CryptoBOM: <state>`). Both require a configured
token, use the SSRF-safe client with 10s timeout, never return or audit the token
or comment body, return `201` with posted metadata (or `200` for dry-run), audit
`GIT_PR_COMMENT`/`GIT_COMMIT_STATUS`, and return `502` on provider failures. The
`comment_body` returned by `POST /api/imports/git-diff` can be posted directly
through `/api/git/pr-comment` by a Git/CI integration.

**Signed policy bundles.** Policy profiles can be exported as Ed25519-signed
JSON bundles via `GET /api/policies/{version}/bundle` (also available from
Policy Studio's **Signed bundle** action): the bundle carries `bundle_version`,
`algorithm`, `key_id`, `created_at`, `tenant_id`, `version`, the profile,
`profile_sha256` and `signature`. The deterministic keypair is derived from the
server's command-signing secret with a policy-bundle domain separation label;
`GET /api/policy-signing-key` publishes `algorithm`, `key_id` and base64
`public_key` for out-of-band verification. `POST /api/policies/import-bundle`
(operator/admin) verifies the key id, profile SHA-256 and Ed25519 signature,
requires the bundle `tenant_id` to match the caller tenant, and stages the
verified profile as a pending maker-checker policy proposal (`import`/`update`,
subject to the 50-pending limit) instead of applying it directly; exports audit
`POLICY_BUNDLE_EXPORT` and imports audit `POLICY_BUNDLE_IMPORT`. Bundle exports
fail with `503` when no signing secret is configured. Writing back Git PRs or
commit status remains future work.

**Typical workflows:** an *operator* triages critical/high findings, runs a dry-run
simulation, creates a wave plan, records approval, enqueues signed migrations and
watches the live status. An *admin* manages policy profiles, fleet config,
webhooks and retention. A *viewer* (auditor/CISO) reads the readiness score,
compliance matrix, and exports.

---

## 6. Platform support

Only **supported** entries are release targets; experimental entries must not be
presented as supported.

| Platform | Tier |
|---|---|
| Ubuntu Server 24.04 LTS, glibc, systemd, x86_64 | **Supported** (native, package/systemd, compose, browser, Helm, E2E, release evidence) |
| Ubuntu 24.04 LTS, arm64 | Experimental (native + arch-neutral Helm render only) |
| Debian 12 / RHEL 9 / musl / non-systemd / Podman | Unsupported |
| Windows 10/11, x86_64 | Supported (primary dev platform; portable agent + server zips, Windows service) |
| macOS | Experimental (agent system keychain certificate and version metadata collector only; no packaged/signed macOS build or service manager yet) |

Packaging verification in CI: Linux deb/rpm builds are checked for reproducibility,
metadata, payload modes and an isolated Ubuntu install→upgrade→remove→purge lifecycle
(`scripts/ci/verify-linux-native-packages.sh`); Windows CI builds the portable ZIP with
`SHA256SUMS`, validates bundled scripts and CLI/log behavior
(`scripts/ci/verify-windows-portable.ps1`), and runs an elevated native service
install→start→log→upgrade→stop→uninstall lifecycle
(`scripts/ci/verify-windows-service.ps1`). The live systemd install/start/upgrade/
uninstall/purge lifecycle requires a disposable systemd host and is run separately
via the `Linux Live systemd Lifecycle` workflow on a self-hosted runner; hosted
`Linux Gate L0` covers the staged package and static unit checks.

The required Linux CI gate is `Linux Gate L0`. Pinned toolchains: Go 1.26.12,
Rust 1.96.0 (+ rustfmt, clippy), Node.js 22.x, protobuf 3.21.x, PostgreSQL 16.x.
Fast PR/main checks also publish a Go coverage profile and enforce
critical-package coverage floors (`scripts/check-coverage.py`); the
`postgres-integration` job runs the live store integration tests against a
disposable `postgres:16` service (`make test-postgres` locally with
`JANUS_TEST_DATABASE_URL` set), covering schema migrations, cross-version
schema upgrades from historical baselines (`v1`, `v68`, `v104` applied into
isolated temporary databases and upgraded via `EnsureSchema` to the latest
schema, verifying data/column preservation, defaults and DSAR; requires
`CREATEDB`/superuser privilege on the DB role and skips cleanly otherwise,
dropping temp databases with `WITH (FORCE)`), cross-replica
migration command claim/requeue, PostgreSQL LISTEN/NOTIFY fan-out, tenant-scoped
reads, wave plans and policy revision/telemetry queries; the scheduled
`nightly` workflow runs the full Linux gate plus a Go policy fuzz smoke and the
agent regression corpus.

**Linux privilege profiles.** The packaged base service is the supported passive
profile. To opt into a privileged mode under systemd, copy only the needed drop-in
from `packaging/systemd/profiles/` to `/etc/systemd/system/janus-agent.service.d/`,
enable the matching TOML flag, then `sudo systemctl daemon-reload && sudo systemctl
restart janus-agent`. `runtime-discovery.conf` exposes ptraceable `/proc` entries;
`process-memory.conf` additionally grants only `CAP_SYS_PTRACE` (and requires privacy
approval); `plugin-cgroup.conf` delegates only the `cpu`/`memory` cgroup v2 controllers
(plugin execution fails closed if limits can't be applied). Active migration and
interception are **unsupported on Linux** (no supported profile). Treat runtime/memory
results as incomplete unless deployment-specific denial tests prove visibility.

**Root provisioning (Ubuntu 24.04 dev host):**

```bash
apt-get update && apt-get install -y \
  build-essential ca-certificates clang cmake curl git jq make ninja-build rsync \
  openssl pkg-config protobuf-compiler shellcheck strace unzip xz-utils zip \
  libclang-dev libpq-dev libsqlite3-dev libssl-dev \
  postgresql-client-16 softhsm2 opensc
rustup toolchain install 1.96.0 --component clippy,rustfmt && rustup default 1.96.0
cd ui && npx playwright install --with-deps chromium     # browser tests
npx playwright test tests/accessibility.spec.ts          # axe-core serious/critical gate
npx playwright test tests/i18n-format.spec.ts            # locale formatting/RTL checks
npx playwright test tests/i18n-compliance.spec.ts        # localized Compliance tab checks
npx playwright test tests/i18n-cbom.spec.ts             # localized CBOM viewer checks
npx playwright test tests/i18n-findings.spec.ts         # localized findings table/drawer checks
npx playwright test tests/i18n-org.spec.ts              # localized Organization tab checks
npx playwright test tests/i18n-overview.spec.ts         # localized Overview agent/graph checks
npx playwright test tests/i18n-timeline.spec.ts         # localized finding timeline checks
npx playwright test tests/i18n-fleet-inventory.spec.ts  # localized Agent Inventory checks
npx playwright test tests/i18n-admin-panels.spec.ts     # localized Admin panels checks
npx playwright test tests/i18n-admin-setup.spec.ts     # localized Admin setup/data-key checks
npx playwright test tests/i18n-tenant-settings.spec.ts  # localized Tenant Settings checks
npx playwright test tests/i18n-memberships-oidc.spec.ts # localized memberships/OIDC checks
npx playwright test tests/i18n-admin-integrations.spec.ts # localized Policy Git/CMDB checks
npx playwright test tests/i18n-ldap-saml.spec.ts         # localized LDAP/SAML checks
npx playwright test tests/i18n-kms-pki.spec.ts           # localized KMS/PKI checks
npx playwright test tests/i18n-admin-lifecycle.spec.ts   # localized lifecycle/step-up checks
npx playwright test tests/i18n-fleet-health.spec.ts       # localized Fleet Health checks
npx playwright test tests/i18n-update-policy.spec.ts      # localized Agent Update Rollout checks
npx playwright test tests/i18n-tenant-llm.spec.ts        # localized Tenant LLM Configuration checks
npx playwright test tests/i18n-migration-approvals.spec.ts # localized Migration approvals checks
npx playwright test tests/high-contrast.spec.ts          # high-contrast mode + axe checks
npx playwright test tests/i18n-visual.spec.ts            # localized overview screenshots
make bootstrap-check && make linux-gate                  # verify
```

Install Go, Rust, and Node from upstream (not Ubuntu's older packages). Docker group
membership grants root-equivalent daemon access — do not add untrusted users.

---

## 7. HSM setup

The HSM backend is **configurable** via `JANUS_HSM_MODE` and is **fail-closed**:

| Mode | Behavior |
|---|---|
| `disabled` | No HSM. `/api/hsm/*` return 501; migration-command signing stays in-process. |
| `software` (default) | In-process keystore. Asymmetric signing is **real ML-DSA (FIPS 204)** via `circl`; RSA/ECDSA are refused. Keys are process-local (lost on restart) — for dev/eval. |
| `pkcs11` | A real PKCS#11 token (SoftHSM2 or hardware). Startup **aborts** if the token can't be opened — there is no silent fallback to software. |

**Signatures are PQC-only.** Asymmetric HSM signing uses ML-DSA/SLH-DSA — never RSA or
ECDSA (Shor's algorithm breaks those). Migration-command signing uses HMAC-SHA256, a
quantum-resistant *symmetric* MAC (CNSA 2.0-accepted), and can be made **HSM-resident**
with `JANUS_HSM_SIGN_COMMANDS=true` so the command key never sits in server memory — the
MAC value and the agent's verification are unchanged.

**SoftHSM2 on Linux (with real ML-DSA):** SoftHSM2 only does ML-DSA when built against
OpenSSL 3.5+. The vendored source under `HSM/tools/SoftHSMv2-source` builds it; the helper
script provisions a token and prints the env (it prefers that PQC build, else the system
SoftHSM2 for HMAC-only):

```bash
eval "$(./scripts/hsm-softhsm-init.sh)"   # sets SOFTHSM2_CONF, JANUS_HSM_MODULE_PATH, label, pin, LD_LIBRARY_PATH
export JANUS_HSM_MODE=pkcs11
export JANUS_HSM_SIGN_COMMANDS=true        # optional: HSM-resident command signing
./bin/janus-server                          # pkcs11 mode; aborts if the token is unavailable
```

**SoftHSM2 on Windows (development):**

```powershell
.\HSM\setup-softHSM2.ps1            # inits a token under HSM/
$env:JANUS_HSM_MODE = "pkcs11"; $env:JANUS_HSM_MODULE_PATH = ".\HSM\bin\softhsm2.dll"
$env:JANUS_HSM_TOKEN_LABEL = "JanusTestToken"; $env:JANUS_HSM_PIN = "1234"
```

**Production HSM** — point `JANUS_HSM_MODULE_PATH` at your vendor PKCS#11 library
(e.g. Thales Luna `cryptoki.dll`, Utimaco `cs_pkcs11_R3.dll`, nCipher `cknfast.dll`) and
select the token with `JANUS_HSM_TOKEN_LABEL` or `JANUS_HSM_SLOT_INDEX`. REST operations:
`/api/hsm/keys` (list), `/api/hsm/keys/generate`, `/api/hsm/sign`, `/api/hsm/verify`
(operator/admin). For PQC asymmetric signing the token must support the ML-DSA mechanisms
(`CKM_ML_DSA*`).

The PKCS#11 client is built into the standard binary on both platforms — Janus treats any
module the same whether it's software, hardware, or a network HSM:
- **Windows**: a native `syscall`-based client (loads the DLL via `golang.org/x/sys/windows`),
  so the normal MSVC/Go build includes it — **no cgo, no mingw**.
- **Linux**: a cgo client (`miekg/pkcs11`); the system C compiler (the Go default)
  builds it. A deliberately static `CGO_ENABLED=0` Linux binary supports only
  `software`/`disabled` — build normally to include `pkcs11`.

To build a real ML-DSA-capable SoftHSM2 on Windows (the system SoftHSM lacks ML-DSA), run
`scripts\windows\build-hsm-deps.ps1` from a *x64 Native Tools Command Prompt for VS 2022*
(needs Strawberry Perl); it builds OpenSSL 3.5 + SoftHSMv2 (`-DENABLE_MLDSA=ON`) and inits
a token. On Linux, `scripts/hsm-softhsm-init.sh` does the equivalent.

### 7.1 Admin key-management CLI

The `janus-server` binary doubles as an admin CLI — no openssl or vendor tools needed:

```bash
janus-server --help                                    # usage (exit 0)
janus-server --version                                 # plain version line (exit 0)
janus-server version --json                            # JSON {name,version,api_version,agent_protocol_version}
janus-server config validate [--json]                  # validate env/config file without starting or printing secrets
janus-server gen-hmac-key                              # 32-byte hex HMAC command key (baseline)
janus-server gen-hmac-key --json                       # JSON {"command_signing_key":"..."}
janus-server hsm info   --module /usr/lib/softhsm/libsofthsm2.so   # list slots: INDEX, slot-id, token
janus-server hsm keygen --module ... --slot-index 0 --pin 1234 --algorithm ML-DSA-65
janus-server hsm pubkey --module ... --slot-index 0 --pin 1234 --label janus-command-mldsa
janus-server hsm list   --module ... --slot-index 0 --pin 1234
janus-server hsm rm     --module ... --slot-index 0 --pin 1234 --label NAME
```

Starting the server with no arguments runs the daemon; unknown flags or
subcommands (or invalid arguments after `--version`/`--help`/`version`/
`gen-hmac-key`) print usage to stderr and exit with code `2` rather than
silently starting the server.

`config validate` exits non-zero with a sanitized configuration error (or JSON
`{ok:false,error}` with `--json`) when required settings are missing/invalid,
and otherwise reports non-secret summary flags such as agent auth mode, TLS
requirements, HTTPS and LLM configuration.
Slots are selected by **index** (`--slot-index`, the 0-based position from `hsm info`),
not the raw slot id, which can be a huge number. `keygen`/`pubkey` print the public key and
its **SHA-256 fingerprint** (hex).

### 7.2 ML-DSA-signed migration commands (server signs, agents verify)

HMAC is the mandatory baseline. To add an asymmetric layer so a compromised agent cannot
forge commands:

1. On the server, generate the ML-DSA command key in the HSM and note its fingerprint:
   `janus-server hsm keygen --module ... --slot-index 0 --pin ... --label janus-command-mldsa`
2. Start the server with `JANUS_COMMAND_SIG_SCHEME=ml-dsa` (+ `JANUS_HSM_MODE=pkcs11` for a
   persistent key). The startup log prints the fingerprint to pin.
3. On each agent, set `command_pqc_fingerprint = "<hex fingerprint>"` in `janus-agent.toml`,
   delivered through your normal trusted config channel.

The agent then verifies HMAC **and** the ML-DSA signature, confirming the public key
embedded in the command matches the pinned fingerprint (TLS-cert-pinning model — the key
needs no secret channel). A fingerprint-pinned agent rejects any command without the
ML-DSA signature (downgrade-resistant). The agent's ML-DSA verification is pure Rust
(`fips204`), so it works on Linux and Windows with no extra dependencies.

**CA-chained command trust (`janus-sig-v2`, WP-029 P3).** Instead of pinning a single key
fingerprint, the command can carry the server's *leaf command certificate* (chained to an
ML-DSA Root CA). The agent bundles that root (`command_root_ca` in `janus-agent.toml`) and
verifies the leaf chains to it — so the signing key can rotate without re-pinning every
agent, and a command without a valid v2 envelope is rejected (downgrade-resistant). ML-DSA
X.509 issuance is pure Go (`cloudflare/circl`, `certmanager.IssueMLDSAChain`); the agent
verifies the chain with `x509-parser` + `fips204`. This is the trust anchor for command
*signing* — distinct from the ECDSA-P384 *transport* cert (§7.3), since Go's TLS stack
cannot serve ML-DSA.

Setup: `janus-server pki command-ca` generates the command Root CA + leaf + key. On the
controller set `JANUS_COMMAND_SIG_SCHEME=ml-dsa`, `JANUS_COMMAND_SIG_CERT_FILE=command.crt`,
and `JANUS_COMMAND_SIG_KEY_FILE=command.key` (the server validates the cert matches the key and
fails closed otherwise). Bundle `command-root-ca.crt` into the agent package and set
`command_root_ca` in `janus-agent.toml`. Keep `command-root-ca.key` offline.

**Revocation.** The supported strategy is short-lived command certificates: issue with a
short `--days` window and re-issue on a schedule — agents reject any leaf past its validity
(tested). Live OCSP/CRL revocation is not yet wired (the Rust OCSP crate is immature and the
agent's TLS stack does not expose CRL injection); short validity is the interim posture.

### 7.3 One-way TLS with a bundled Root CA (WP-029 P2)

`janus-server pki init` issues a self-signed **Root CA** plus a **leaf server certificate**
so the controller can serve gRPC + HTTP over TLS and agents validate it against a bundled
trust anchor (no public CA, no fingerprint pinning):

```bash
janus-server pki init --cn janus.example.com \
  --dns janus.example.com,controller.internal --ip 10.0.0.5 \
  --alg ECDSA-P384 --out ./pki
# writes: root-ca.crt (agent trust anchor) · root-ca.key (keep offline)
#         server.crt + server.key (controller TLS)
```

- **Algorithm:** `ECDSA-P384` (default, CNSA 2.0 transitional, issued in-process) or
  `ML-DSA-65` / `ML-DSA-87` (FIPS 204, requires **OpenSSL 3.5+** on the host — the command
  fails with a clear error otherwise, since Go's stdlib X.509 cannot sign ML-DSA yet).
- **Controller:** set `JANUS_TLS_CERT_FILE=./pki/server.crt` and
  `JANUS_TLS_KEY_FILE=./pki/server.key`.
- **Agent:** bundle `root-ca.crt` into the agent package and set `tls_ca_cert` (and an
  `https://` `controller_endpoint` / `http_controller_endpoint`) in `janus-agent.toml`. The
  agent validates the server cert chain against this root on **both** the gRPC channel and
  the HTTP endpoints (config, scan-command, heartbeat, diagnostics). Keep `root-ca.key`
  offline — it is only needed to issue more certs.

This is the server→agent transport trust anchor; it composes with the per-agent HMAC
identity (§ agent→server auth) and the optional ML-DSA command signatures above.

---

## 8. Crypto-agility scorecard

Measures how cheaply the fleet can swap any algorithm — a property of architecture,
not of the algorithm in use. Computed over persisted findings (no re-scan) by
`server/internal/agility/scorecard.go`; surfaced at `GET /api/agility/scorecard`
(fleet aggregate + per-host).

| Metric | Target | Meaning |
|---|---|---|
| **HardcodeIndex** | < 5% | Fraction of findings whose asset is a source file (call sites needing a code change to migrate) |
| **NegotiationCoverage** | > 90% | Fraction of services that can negotiate algorithms without a redeploy |
| **BlastRadiusScore** | lower better | Normalized count of distinct assets using the most-widespread algorithm |
| **TTSA** | < 30 d planned / < 7 d emergency | Wall-clock from profile change to ≥99% fleet compliance |
| **ProfileAdoptionLatency** | < 14 d | Days from policy switch to the last in-scope finding remediated |

**Maturity levels** (`computeMaturity`, both conditions strict, highest tier first):

| Level | Name | HardcodeIndex | NegotiationCoverage |
|---|---|---|---|
| 4 | crypto_agile | < 0.02 | > 0.90 |
| 3 | agile | < 0.05 | > 0.80 |
| 2 | planned | < 0.20 | > 0.60 |
| 1 | reactive | < 0.50 | > 0.20 |
| 0 | none | otherwise / no findings | — |

`top_blast_radius` identifies the highest-concentration algorithms — migrate those
first. Read maturity as a **trend, not a grade**: a single Level-0 snapshot is an
inventory signal, not a condemnation. Improve HardcodeIndex via provider abstraction
(JCA/CNG/PKCS#11/Tink-style APIs) and NegotiationCoverage via configurable cipher-group
TLS termination.

> Implementation note: the scorecard computes `NegotiationCoverage` from finding data
> only (no service-discovery counts are passed in), so it reads 0.0 and the maturity
> level derived from it stays low. A separate per-adapter **negotiation harness**
> (`/api/agility/exercise`, also folded into the scorecard response) populates a
> `negotiation` field and a labeled **TTSA estimate**; `ProfileAdoptionLatency` is
> filled only when a policy-switch timestamp is supplied. Read the current scorecard
> primarily through its HardcodeIndex and blast-radius signals.

---

## 9. Capability maturity framework

Five dimensions; overall maturity is the **minimum across all five** — one weak
dimension bounds the program. No feature is "supported" without passing its release
gates.

| # | Dimension | Measures | Current status |
|---|---|---|---|
| 1 | Discovery Coverage | breadth + precision of detection | **Level 3** (regex source + binary + dependency + network, directive-aware config parsing, confidence floors, test-path classification without findings, inline/baseline suppression, curated language/detector and adversarial policy-finding benchmark corpora run in CI; Level 4 needs full multi-language AST + dataflow and a labeled field FP budget per [ADR 0004](adr/0004-ast-semantic-analysis-roadmap.md)) |
| 2 | Assessment Accuracy | confidence in severity/compliance | **Level 2–3** (CNSA/NIST rules, context-aware severity, ConfidenceAnalyzer, schema-validated LLM triage; Level 4 needs versioned signed control packs + independent corpus) |
| 3 | Agility Metrics | measure + act on agility | **Level 3** (all five metrics, per-adapter negotiation harness, dashboard; Level 4 needs live end-to-end drills + CRQC-deadline TTSA) |
| 4 | Migration Safety | correctness + reversibility | **Level 3** (HMAC + atomic rollback, sandbox simulation, wave state machine + readiness checklist, dependency-graph gating; Level 4 needs canary execution automation + golden repos) |
| 5 | LLM Trustworthiness | authority-inversion enforcement | **Level 3** when enabled — all 8 invariants, immutable provenance, abstention, opt-in binary policy, schema-validated remediation suggestions with deterministic patch validation (human approval always required), request/token budget enforcement, an injection-defense test suite + labeled regression corpus (`server/internal/llm/testdata`). Level 4 needs published precision/recall from a live-provider run over that corpus. **Level 4 if LLM is disabled** (the safest config). |

**Reversibility classification** (Level 3+): config changes are reversible (backup is
the rollback); certificate issuance is semi-reversible; root-key destruction or
signed-artifact publication is irreversible and requires m-of-n approval with
proposer ≠ approver ≠ key custodian.

**Advancing:** to Level 2 — signing key set, a policy profile loaded, multi-source
scans active. To Level 3 — scheduled scans, confidence stored, ≥2 sensor classes on
≥85% of the estate, `analysis_only` LLM with all invariants verified, at least one
wave plan + dry run, one planned-swap game-day with recorded TTSA. To Level 4 —
published FP-budget corpus, signed control packs, canary automation, LLM eval gate,
annual emergency-swap game-day with dormant dual-control SLH-DSA root keys.

**Assessment cadence:** metrics recompute every scan; weekly regression review;
per-policy-switch and per-wave-close-out re-scoring; quarterly governance-board review;
recalibration on every LLM model-pin change; annual emergency-swap game-day + external
review; immediate re-score on any incident. Outputs are archived as signed evidence —
maturity is a continuously updated, auditable view, not a point-in-time certificate.

---

## 10. Migration wave planning

A **wave plan** groups assets + algorithm targets into a named, sequenced batch to
reduce blast radius: Wave 1 proves the rollout pattern on representative assets before
later waves touch critical ones. Sequence by QRisk (data lifetime + migration lead
time vs the CRQC horizon) and blast radius. **Wave plans do not drive automated
execution** — they are coordination/audit artifacts; actual changes still go through
HMAC-signed `MigrationCommand`s with human approval.

**Lifecycle** (terminal states have no outbound transitions):

```
planned ── activate ─► active ── complete ─► completed ── rollback ─► rolled_back (terminal)
   │                      │
   │                      ├─ rollback ──────────────────────────────► rolled_back (terminal)
   │                      └─ canary evaluate: any target failed ────► rolled_back (terminal)
   └─ cancel ─► cancelled ┘
                  active ── cancel ─► cancelled (terminal)
```

Only `planned`/`cancelled` waves may be deleted; `completed` and `rolled_back` waves are
permanent, undeletable audit records. There is no pause state — an active wave in
difficulty is cancelled or rolled back.

**Rollback campaigns and canary promotion.** Operators roll back an `active` or
`completed` wave with `POST /api/waves/{id}/rollback` (optional `{"reason": "..."}`, ≤500
chars, no control characters). The wave becomes terminal `rolled_back` with
`rolled_back_at`, `rolled_back_by`, `rollback_reason` and `canary_decision=manual_rollback`;
the transition is audited as `WAVE_PLAN_ROLLBACK`, and dependent waves remain blocked
because a rolled-back dependency is not `completed`.

Active waves with `canary_targets` can be evaluated with `POST
/api/waves/{id}/canary/evaluate`. The server inspects the latest non-dry-run
`migration_transactions` outcome for each canary host (dry-run commands and hosts outside
the canary list are ignored):

- **any target `failed` or `rolling_back`** → automatic rollback: the wave becomes
  `rolled_back` with `canary_decision=auto_rolled_back`, `rolled_back_by` set to the actor,
  and a reason naming the failed hosts; audit `WAVE_PLAN_CANARY_ROLLBACK`; dependent waves
  stay blocked;
- **every target `succeeded`** → promotion: the wave becomes `completed` with
  `canary_decision=promoted`; audit `WAVE_PLAN_CANARY_PROMOTE`;
- **otherwise** (missing, pending or in-progress migrations) → `pending`: the wave stays
  active, `canary_evaluated_at` is recorded, and no audit entry is written.

The response reports `decision`, `wave_status`, counts and per-target signals
(`state`: `missing`/`pending`/`in_progress`/`rolling_back`/`succeeded`/`failed`).
Wave Plan cards show the canary decision, target count and rollback actor/reason, and
expose **Evaluate canary** (active waves with canary targets) and **Roll back** buttons
with confirmation. `PUT /api/waves/{id}` cannot set `rolled_back` directly.

**Create** via `POST /api/waves` (operator/admin): `name` (non-empty), `wave_number`
(≥1), optional `description`, `asset_ids[]`, `algorithm_targets[]`, `start_date`,
`target_date` (not before start). The server enforces exactly those three validation
rules; `asset_ids`/`algorithm_targets` are operator-populated and not server-validated.
`PUT /api/waves/{id}` changes status only; `DELETE` honors the deletion constraints.
Every create/status-change/delete writes an audit log entry.

**Pre-activation readiness checklist** (surfaced under `checklist` in `GET /api/waves`):

1. All in-scope assets have a completed discovery scan.
2. Critical/high findings reviewed and triaged.
3. Dry-run simulation (`POST /api/sandbox/simulate`) passed for a representative asset.
4. Rollback plan documented (config inverse + tested atomic rollback; dual-validity windows for cert/key changes).
5. Stakeholder/governance approval recorded in the audit log (separation of duties for key/anchor/protocol-default changes).
6. Monitoring alerts configured (negotiation-failure rate, downgrade events, handshake-latency p99, error-class delta).

**Execution flow:** discovery → wave planning → simulation → human approval → wave
activation (records intent) → enqueue HMAC-signed commands → agent applies
(backup → write → validate → reload → TLS verify → auto-rollback) → wave close-out
when all in-scope findings are confirmed remediated and monitoring is clean. The safety
gates operate independently of wave status and are never bypassed by activation.

---

## 11. Interoperability reference

Shipped profile targets: `nist-pqc-2026.1` → X25519MLKEM768 / ML-DSA-65;
`cnsa-2.0` → ML-KEM-1024 / ML-DSA-87; `custom-enterprise` → X25519 / ECDSA-P256.

**Key/signature sizes (bytes):** ML-KEM-768 pk 1184 / ct 1088; ML-KEM-1024 pk 1568 /
ct 1568; X25519MLKEM768 pk 1216 / ct 1120; ML-DSA-65 pk 1952 / sig 3309; ML-DSA-87
pk 2592 / sig 4627; SLH-DSA-128s pk 32 / sig 7856; X25519 32/32; ECDSA-P256 64/72.

**Library/adapter support (highlights):** OpenSSL 3.5+ native for ML-KEM/ML-DSA/SLH-DSA
and X25519MLKEM768; OpenSSL 3.3/3.4 via oqs-provider; rustls 0.23+ via oqs; BoringSSL
ships X25519MLKEM768 to Chrome/Android; OpenSSH 9.9+ `mlkem768x25519-sha256`; Go via
cloudflare/circl; **Windows SChannel has no hybrid TLS group (as of 2025-08)** — treat
Windows TLS endpoints as a compensating-control case and migrate at the reverse proxy.

**Known failure modes & mitigations:**

| Failure mode | Mitigation |
|---|---|
| ClientHello fragmentation (hybrid key shares exceed one packet) | Verify path MTU + middlebox behavior; fall back to classical group on failure |
| Silent downgrade to classical | Assert the negotiated group post-handshake (agent `verify_post_migration`) |
| Library/provider group-ID mismatch | Pin the IANA codepoint (X25519MLKEM768 = 0x11EC) on both ends |
| Oversized ML-DSA certificate chains | Stage PQC leaf + classical intermediate; validate against target clients first |
| SChannel lacks a hybrid group | Migrate at nginx/apache reverse proxy instead |

**Adapter certification checklist:** target negotiates against a reference peer →
negotiated group asserted post-handshake → rollback exercised → cert chain validates
on the client set → handshake-size increase within MTU/middlebox tolerance → §failure
modes reviewed.

---

## 12. Use cases & case studies

Twelve production playbooks spanning passive compliance, active migration, HSM, and
observability:

| # | Scenario | Core technology |
|---|---|---|
| 1 | Passive CI/CD compliance check | CLI `check` → SARIF upload + compliance gate |
| 2 | Host certificate-store audit | certutil/PowerShell, CNSA curve checks |
| 3 | Open listening-socket discovery | Socket API / `ss`, FHE library detection |
| 4 | Fleet TLS policy sweeping | Schannel registry mutator, profile-aware targets |
| 5 | Shadow crypto-DLL auditing | symbol audit + side-channel detection |
| 6 | Supply-chain OSV.dev sync | OSV API, CVSS parsing, confidence thresholds |
| 7 | Nginx PQC migration with rollback | sandbox simulation, runtime interception |
| 8 | Schannel policy failover rollback | registry backup, regex DWORD parsing |
| 9 | Memory scraping for plaintext keys | ReadProcessMemory / `/proc/PID/mem` PEM headers |
| 10 | Remote CA root rotation | PowerShell + ML-DSA, HSM signing |
| 11 | HSM-protected key lifecycle | PKCS#11 / SoftHSM2 full lifecycle |
| 12 | Real-time fleet observability | WebSocket hub, structured logging, i18n |

**Selected detail:**

- **GitHub Action (Janus CI Gate):** `actions/janus-ci-gate/action.yml` can be used as `uses: Sean-Khorasani/Janus_CryptoBOM/actions/janus-ci-gate@main` in either `mode: scan` (runs `scripts/janus-ci.sh` on the workspace with `fail-on`, producing SARIF/CBOM outputs) or `mode: api` (checks a running server's `/api/health`, `readiness_score` against `min-readiness`, and open findings at/above `severity`, writing a markdown step summary and optional JSON report). The standalone Python gate script (`actions/janus-ci-gate/janus_ci_gate.py`) can be run directly in other CI systems; see `actions/janus-ci-gate/README.md`.
- **CI gate (1):** `janus-agent check ./src --format sarif --output janus-findings.sarif` (scans source + binary + dependencies; formats `text` default, `json`, `sarif`, `cyclonedx`; exit 1 when findings match `--fail-on any|info|low|medium|high|critical`, default `any`). The `json` report includes a negative-evidence `coverage` section (source files scanned/analyzed/skipped, files without crypto inventory, components with and without findings, clean component paths, test-only algorithm counts, findings by rule and severity) so a clean result documents what was scanned. Upload SARIF via `github/codeql-action/upload-sarif`, or run `./scripts/janus-ci.sh ./src --fail-on critical` (writes SARIF, coverage JSON and CycloneDX CBOM).
- **Side-channel detection (5):** `discovery/sidechannel.rs` flags secret-dependent branches (CRITICAL), non-constant-time MAC/hash comparison (HIGH), secret-indexed table lookups (MEDIUM), ciphertext equality (LOW).
- **OSV severity (6):** CVSS → Janus level — 9.0+ Critical, 7.0–8.9 High, 4.0–6.9 Medium, 0.0–3.9 Low.
- **Sandbox simulation (7):** `POST /api/sandbox/simulate` returns recommended KEM/signature, a unified-diff patch, impact estimate, and validation checklist — no execution.
- **Memory scan (9, Linux):** reads `/proc/PID/maps` then `/proc/PID/mem` via `pread` for PEM private-key headers (PKCS#8/RSA/EC/DSA/OpenSSH).

---

## 13. Observability & maintenance

### 13.1 Logging

- **Server:** JSON via `log/slog`; level `JANUS_LOG_LEVEL`.
- **Agent:** structured JSON operational logs on stderr, level via `RUST_LOG` (`error|warn|info|debug|trace`, default `info`).
- **SIEM / signed webhooks:** `GET /api/export/siem` streams generic JSON-lines, `GET /api/export/ocsf` streams OCSF v1.3 Detection Finding NDJSON (class_uid 2004, type_uid 200401, severity_id mapped from Janus severity 1-5, device host/UUID, algorithm/rule observables and unmapped finding fields), and `GET /api/export/cef` emits ArcSight CEF lines (`CEF:0|Janus|CryptoBOM|...` with escaped header/extension values and severity 2-10). Async export jobs and scheduled reports accept `siem`, `ocsf` and `cef` formats alongside `cyclonedx`, `csv` and `sarif` (`json` for scheduled reports only); async export jobs and scheduled reports also accept `pdf` executive posture summary PDF, `trends` (90-day posture snapshot CSV) and `compliance` (tenant HTML compliance report with active exceptions applied; `trends` and `compliance` are not synchronous `GET /api/export/...` routes, they are generated by the async export worker and scheduled report runner). Critical findings enqueue durable tenant-scoped signed webhook deliveries (`webhook_deliveries`, schema 64): each request carries `X-Janus-Event`, `X-Janus-Delivery-ID`, `X-Janus-Event-ID`, optional `X-Janus-Token` and `X-Janus-Signature: sha256=<HMAC-SHA256(raw body, secret_token)>`; a background worker (`JANUS_WEBHOOK_WORKER_INTERVAL`, default 2s) retries failures with exponential backoff from `JANUS_WEBHOOK_RETRY_BASE` (default 5s, capped at 1h) up to 5 attempts then moves to `dlq`. Operators inspect history via `GET /api/webhooks/deliveries[/{id}]`, redrive with `POST /api/webhooks/deliveries/{id}/retry` (audit `WEBHOOK_DELIVERY_RETRY`), send synthetic signed test events with `POST /api/webhooks/test` (audit `WEBHOOK_TEST_SEND`), and read the event/signing catalog at `GET /api/webhooks/events`. Deliveries survive restarts/replicas via `FOR UPDATE SKIP LOCKED` claims. Webhook and notification delivery lists support opaque `cursor` keyset pagination for the `created_at DESC, delivery_id DESC` order, return filtered `X-Total-Count` totals and `X-Next-Cursor` on full pages, and reject malformed cursors or invalid notification `limit` values (`1-500`) with `400`. Audit export at `GET /api/export/audit?format=csv`.

### 13.2 Real-time & metrics

- **WebSocket** `ws://HOST:8080/api/ws`: `telemetry_update`, `finding_status`, `migration_enqueued`, `migration_status`, `policy_switched`, `lab_simulation`. 15 s ping keepalive; UI falls back to 10 s polling. Connections authorize with a short-lived single-use `?ticket=` from `POST /api/ws/ticket`; tickets and migration delivery state are stored in PostgreSQL so any replica can redeem/deliver, and events fan out across replicas via PostgreSQL NOTIFY.
- **Signed agent update distribution:** set `JANUS_AGENT_UPDATE_DIR` to a directory containing `janus-agent-linux-amd64`, `janus-agent-linux-arm64`, `janus-agent-windows-amd64.exe`, or `janus-agent-windows-arm64.exe` (optional `JANUS_AGENT_UPDATE_VERSION` overrides the recommended version). `GET /api/agent/upgrade` then returns a command-key HMAC-signed manifest listing each artifact's `os`, `arch`, `sha256`, `size` and agent-auth download URL, and `GET /api/agent/upgrade/artifact/{os}/{arch}` streams the binary (host-bound agent auth + `host_uuid`, `X-Checksum-SHA256` response header).
- **Rollout policy per tenant:** admins configure `GET/PUT /api/tenant/update-policy` with `channel` (default `stable`, slug `^[a-z0-9][a-z0-9_-]{0,31}$`), `rollout_percent` (`0..100`, default 100), `paused` (default false), and an optional UTC maintenance window `maintenance_start`/`maintenance_end` (`HH:MM`, both-or-neither, start≠end; windows may wrap midnight). Agents send their `update_channel` (`JANUS_UPDATE_CHANNEL`, default `stable`) with `/api/agent/upgrade?host_uuid=…&channel=…`; the server resolves the host's tenant and withholds artifacts (`auto_upgrade_available:false`) when the rollout is paused, the channel differs, `rollout_percent` is 0, a deterministic `host_uuid`/version/channel bucket falls outside the percentage, or the current UTC time is outside the maintenance window. Policy updates are audit-logged (`AGENT_UPDATE_POLICY_UPDATE`); responses include `rollout_policy` with `maintenance_open`/`eligible`; dashboards without `host_uuid` are not rollout-gated and receive the policy summary. Admins can optionally scope the rollout to caller-tenant agent groups via `target_group_ids` (≤50, deduped, empty = all agents; omitted preserves the existing selection), or define ordered **staged rollout rings** via `rollout_rings` (≤10 entries `{name, target_group_ids, rollout_percent}` with unique names and an optional catch-all final ring with empty `target_group_ids`). When rings are configured, the upgrade endpoint resolves the host's enabled matching groups (static or dynamic), selects the first matching ring (or final catch-all), applies that ring's rollout percent with a deterministic bucket keyed by host/version/channel/ring name, and withholds artifacts when no ring matches; advancing a rollout means editing rings/target groups (partial updates without `rollout_rings` preserve them). The **Agent Update Rollout** panel is admin-editable for channel/percent/pause/maintenance window, target-group checkboxes and ordered staged rollout rings (add/remove/reorder ring rows with name, percent and per-group checkboxes; empty group selection is labeled as catch-all), and shows the agent version inventory; `rollout_policy` responses include `target_group_ids`, `rollout_rings`, `selected_ring` and `eligible`.
- **Agent-side signed auto-update:** opt in with `auto_update = true` (or `JANUS_AUTO_UPDATE=true`), tune `update_check_interval_seconds` (default 21600, range 60-604800), and select an update ring with `update_channel` (or `JANUS_UPDATE_CHANNEL`, default `stable`; matched against the tenant rollout policy above). While idling, the agent calls `/api/agent/upgrade?host_uuid=…&channel=…` with host-bound agent auth, verifies the manifest HMAC with the command signing key (unsigned or mismatched signatures are rejected), enforces signed size/SHA-256 on the downloaded artifact, rejects stale/replayed manifests (persisted timestamp watermark), atomically swaps the binary while keeping `<exe>.prev`, runs `<exe> --version` as a health check, restores the previous binary on failure, and re-execs the updated binary on Unix. On Windows a running service binary cannot be replaced in place; with auto-update enabled the agent reports the saved-update error and the binary is updated through the service/package tooling. Staged rollout rings can be gated automatically: set `promotion_min_coverage_percent` (1-100) on the tenant update policy so every ring before a host's ring must have at least that percentage of its managed agents reporting the recommended version (health snapshots over the last 24h) before the later ring is eligible, optionally with `promotion_max_command_failure_percent` (default 100) blocking promotion when earlier-ring agent command failures exceed the threshold. `GET /api/agent/upgrade` exposes a `promotion_gate` block with per-ring members/upgraded/coverage, command totals/failures, `ready` and `reason`, plus `blocked_ring` when a host is withheld; ring 0 is never gated by its own coverage. The **Agent Update Rollout** panel includes both gate inputs and persists them with the policy. Dry-run selection is also available internally (`check_and_install_update(..., apply=false)`), and an update is only applied when the signed recommended version is newer than the running agent version and the server marks the agent eligible for the rollout. Operators can revert a bad rollout with the `rollback-upgrade` control verb (see fleet management above): the agent swaps `<exe>.prev` back into place after a health check, records `update_rollback_hold_version` in its local cache, and reports the recommended version as held until the server recommends a different version.
- **Tracing (OTLP/HTTP JSON):** set `JANUS_OTLP_ENDPOINT` (for example an OpenTelemetry Collector `/v1/traces` endpoint) to export HTTP server spans (`HTTP <method> <normalized-route>`, with method/route/scheme/status/duration/tenant attributes and no query strings) and gRPC unary/stream spans (`rpc.system=grpc`). Incoming W3C `traceparent` headers/metadata continue the trace; responses echo `traceparent`. Spans are buffered in a bounded queue and flushed on shutdown; unsampled parents are propagated without exporting. `JANUS_TRACES_SAMPLE_RATIO` applies to root spans. Sampled traces also correlate to metrics: each HTTP latency histogram bucket sample carries a Prometheus exemplar (`# {trace_id="<id>"} <seconds> <unix_ts>`) for the most recent request observed in that bucket, enabling Grafana/Tempo trace-to-metrics drilldown without increasing cardinality.
- **Prometheus** `GET /metrics`: `janus_build_info`, `janus_assets_total`, `janus_components_total`, labeled `janus_findings_total{severity,status}`, `janus_critical_findings_total`, `janus_high_findings_total`, `janus_open_migrations_total`, per-tenant posture gauges (`janus_tenant_assets`, `janus_tenant_open_findings`, `janus_tenant_critical_findings`, `janus_tenant_high_findings`, `janus_tenant_notification_routes`), queue depths (`janus_queue_depth{queue,state}` for agent commands, migration commands, LLM jobs, notification deliveries), `janus_ingest_lag_seconds`, `janus_progress_events_estimate`, certificate health (`janus_certificates_tracked{state}`), crisis-response metrics (`janus_crisis_plans{tenant,status}`, `janus_crisis_actions{tenant,status}`, `janus_crisis_containment_active{tenant}`, `janus_crisis_auto_actions_pending_command{tenant}`, `janus_crisis_critical_business_services{tenant}`, `janus_crisis_pending_linked_cases{tenant}`, `janus_crisis_oldest_open_plan_age_seconds{tenant}`), migration outcomes (`janus_migrations_total{state}` + duration summary), auth/authorization failures (`janus_auth_failures_total{reason}`), audit append failures (`janus_audit_write_errors_total`), LLM usage (`janus_llm_calls_total`, `janus_llm_tokens_total`, `janus_llm_avg_latency_ms`, `janus_llm_jobs_total` - by model/status), HTTP request counters + latency histogram (with sampled `trace_id` exemplars on buckets when tracing is enabled), webhook-dispatch outcomes + dispatch-duration summary, and DB-pool gauges. Ship `deploy/observability/grafana-dashboard.json`, `deploy/observability/arremon-dashboard.json` (Arremon edge metrics: requests/status/latency, TLS handshakes/failures, gateway auth failures and rate limiting by scope, proxy cache hit ratio, upstream failures/retries/5xx, offload queue depth), `deploy/observability/prometheus-rules.yml` alert rules (Janus + Arremon groups), [`SLO.md`](SLO.md), and [`docs/RUNBOOKS.md`](RUNBOOKS.md). Webhook URLs are redacted in logs (scheme+host only).
- **Agent health:** 5 s heartbeats carry scan progress, CPU, memory, phase; agents with `last_seen > JANUS_AGENT_STALL_SECONDS` count as stalled in `/api/overview`. The diagnostics buffer is capped and cleared after successful upload.
- **Quantum-readiness score** (`/api/overview` + compliance report): server-authoritative `readiness-v2` formula `100 − (eligible open critical×18 + high×8 + medium×2 + low×1 + stalled agents×15) + capped remediation bonus (≤20)`. Triaged findings (`remediated`, `accepted_risk`, `false_positive`) are excluded; `grace_period_days` exempts recently created open findings from the penalty. Weights, bonus cap and grace period are per-tenant via `GET/PUT /api/readiness/config` (operator/admin writes). `/api/overview` returns `readiness_formula`, `readiness_config` and `readiness_breakdown` (`critical_open`, `high_open`, `medium_open`, `low_open`, `grace_excluded`, `penalty_from_findings`, `penalty_from_stalled`, `remediation_bonus`, `total_score`) for explainability and the dashboard tooltip.

### 13.3 Maintenance routines

- **DB schema** upgrades run automatically on server start (`EnsureSchema`, transactional). Take a PostgreSQL backup before upgrading the server binary: `scripts/backup-postgres.sh [dir]` writes a custom-format dump and SHA-256 checksum; restore with `scripts/restore-postgres.sh <dump> --force` after stopping servers. Operational alert procedures are in [`RUNBOOKS.md`](RUNBOOKS.md).
- **Agent queue:** encrypted payloads persist in SQLite until acknowledged; `VACUUM` runs every 24 h. No automatic TTL — monitor queue depth (failed uploads accumulate).
- **Retention:** each tenant has its own retention policy (seeded 90 days with auto-purge enabled); an hourly background worker purges expired telemetry payloads, progress events, diagnostics, historical scan runs (with cascading scan components and finding occurrences) and terminal LLM analysis jobs (cascading verdicts, provenance and suggestions) tenant-by-tenant while keeping audit logs append-only and never deleting findings/telemetry from other tenants. Adjust or disable auto-purge via `GET/POST /api/retention`; configuring one tenant's policy never changes another tenant's. Manual purge is tenant-scoped and blocked by legal hold. Configure PostgreSQL backups/WAL archiving separately.
- **Secret rotation:** rotating `JANUS_COMMAND_SIGNING_KEY` invalidates buffered commands signed with the old key (they fail HMAC and are rejected) - drain or re-issue. Rotate `JANUS_JWT_SECRET` to invalidate existing dashboard sessions (all users must log in again). Per-agent credentials rotate with a new enrollment or `janus-server agent rotate`; local user passwords rotate via `/api/auth/change-password` (protected overrides revoke existing sessions) or the admin user API, and password hashes can be supplied via `JANUS_<ROLE>_PASSWORD_HASH_FILE`. Rotate LLM keys on the secret schedule (restart replicas after replacing `JANUS_LLM_API_KEY_FILE`) and recalibrate on any model-pin change.
- **External secret managers (Vault/KMS):** Janus has no in-process Vault/KMS client; the supported contract is environment variables or `*_FILE` paths (command-signing key, JWT secret, agent key master, database URL, LLM API key, role passwords/hashes, HSM PIN, TLS keys). Inject secrets into mode-0600 files at boot with your platform's secret mechanism - systemd `LoadCredential=`/`LoadCredentialEncrypted=`, Kubernetes Secrets or the Secrets Store CSI driver, Docker secrets, or `vault agent` templates - then reference them through the corresponding `*_FILE` variable so secret values stay out of process environments and images. Prefer `JANUS_CONFIG_FILE` only for non-secret settings, keep backups encrypted with KMS-managed keys, and pair file-based injection with the automated secret-scanning gate in CI.
- **Wiping agent data:** delete the SQLite cache file; the agent recreates schema on next start.

### 13.4 Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| Server exits immediately at startup | `JANUS_COMMAND_SIGNING_KEY` unset — it is required, no default |
| Agent refuses to start | `command_signing_key` empty in TOML/`janus.env` — set it (`openssl rand -hex 32`) |
| `503` from `/api/llm/analyze` (or other `/api/llm/*`) | LLM disabled (`JANUS_LLM_BASE_URL` unset) — expected unless LLM features are enabled |
| Dashboard can't reach API (CORS) | Set `JANUS_UI_DIR` to serve UI same-origin, or set `JANUS_CORS_ORIGIN` to the origin hosting `ui/` |
| Agent shows offline | Heartbeat older than `JANUS_AGENT_STALL_SECONDS`; check network path to the HTTP endpoint |
| gRPC bind error "address in use" | Another server is on :9443; stop it or change `JANUS_GRPC_ADDR` |
| PQC migration "downgraded to classical" | Peer lacks the hybrid group — assert post-handshake; see §11 failure modes |
| Runtime/memory scan returns little on Linux | Needs the privileged profile + capability (`CAP_SYS_PTRACE`); results are incomplete otherwise |

---

## 14. Versioning & release artifacts

`VERSION.env` is the canonical release contract. Component manifests use the base
SemVer `JANUS_VERSION`; release builds append `+YYMMDD.sequence` for display and use
`-YYMMDD.sequence` in artifact names. Increment `JANUS_BUILD_SEQUENCE` for every build
published on the same date.

Compatibility is independent of product version: `JANUS_API_VERSION` is exposed at
`/api/health`; `JANUS_UI_REQUIRED_API_VERSION` is compiled into the UI (it rejects a
mismatched server); `JANUS_AGENT_PROTOCOL_VERSION` / `JANUS_AGENT_MIN_SERVER_VERSION`
describe agent/server compatibility.

**Build artifacts:**
- Linux: `make release-linux` → server+UI and portable-agent tarballs, native DEB/RPM agent packages, and SHA-256 checksums under `dist/packages/`.
- Windows: `win-build.bat package` or `.\win-build.ps1 -Package` → equivalent server+UI and agent ZIPs.
- Portable copy-and-run bundles: `make portable` (Linux) / MSBuild `Portable` target (Windows) → `dist/portable/`.

Release archives intentionally exclude credentials, signing keys, TLS private keys,
databases, logs, and generated endpoint identity/state.

### CI/CD integration

```yaml
# .github/workflows/janus-scan.yml
- uses: actions/checkout@v4
- run: janus-agent check . --format sarif --output janus-findings.sarif --fail-on critical
  continue-on-error: true
- run: janus-agent check . --format json --output janus-check.json --fail-on critical
  continue-on-error: true
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: janus-findings.sarif }
```

`janus-check.json` (`schema: janus-check-report-v1`) carries the findings plus a
`coverage` object with the negative-evidence summary; pair it with the
`--fail-on` exit code for the actual gate. `--format cyclonedx --output
janus-cbom.json` emits the CycloneDX CBOM. Omit `--output` to print structured
formats to stdout; text output always prints to stdout and is also written to
`--output` when provided.

### API automation SDKs (Go, Python and TypeScript/JavaScript)

First-party API clients live in the repository:

- **Go:** `server/pkg/janusclient` (package `janusclient`, standard library
  only; import path is the module path from `server/go.mod` plus
  `/pkg/janusclient` — run `cd server && go list -m` to print it).
- **Python 3.9+:** `sdk/python/janus_sdk.py` (`import janus_sdk`; standard
  library `urllib` only, no third-party packages).
- **TypeScript/JavaScript (Node 18+ / modern browsers):**
  `sdk/typescript/janus_sdk.mjs` + `janus_sdk.d.ts` (global `fetch` only, no
  runtime packages).

All support JWT login (with optional TOTP code) or `jn_` API-token bearer auth,
MFA step-up tokens (`X-Janus-Step-Up`) for active migrations, the `/api/v1`
alias (`WithAPIPrefix("/api/v1")`, `api_prefix="/api/v1"` or
`apiPrefix: "/api/v1"`, or a base URL ending in `/api/v1`), offset and
`X-Next-Cursor` keyset pagination with
non-advancing-cursor loop guards, `Idempotency-Key` case creation with safe
retry rules, SOC case `ETag`/`If-Match`/`If-None-Match` (412 and 304 handling),
and expose `X-Janus-Approval-Status` on migration enqueue so callers can tell
an immediate `queued` command from one held for m-of-n approval (`pending`).
Retries are bounded and honor `Retry-After`: `429` is retried on all methods,
while `502`/`503`/`504` and transport failures are retried only on GET/HEAD or
idempotent-key requests (never on non-idempotent POSTs). Python and
TypeScript/JavaScript refuse HTTP redirects to protect bearer tokens and map
HTTP statuses to typed exceptions; Go returns `*janusclient.Error` (inspect via
`errors.As` or `janusclient.IsStatus`) handling both JSON and plain-text error
bodies.

Full reference and examples: **[SDKS.md](SDKS.md)** (endpoint contract:
[API_REFERENCE.md](API_REFERENCE.md)). Run `make test-sdks` from a checkout to
execute the Go SDK unit tests, Python `unittest` suite, TypeScript `node:test`
suite, the stdlib-only Ansible collection unit suite (`janus.cryptobom`
modules for overview gating, finding status, plugin registry and agent groups
under `ansible/collections/ansible_collections/janus/cryptobom`) and the
Terraform provider unit tests (`janus/janus` provider for overview, plugin
registry and agent groups under `terraform/provider`); CI also runs
the Go, Python and TypeScript SDKs against the real server middleware stack
(`sdk_contract_test.go`, `sdk/python/tests/smoke_live.py` and
`sdk/typescript/tests/smoke_live.mjs`).

---

*Technical/architecture details: **[ARCHITECTURE.md](ARCHITECTURE.md)**. Fast install:
**[QUICKSTART.md](QUICKSTART.md)**.*
