# Crypto Crisis Response: Scenarios, Requirements & Action Plans

This document describes how Janus supports organizations before and during a
cryptographic crisis: what can break, who needs what information, how exposure
is prioritized in business terms, and how Janus turns that into an executable
mix of automatic agent remediation and manual work.

The current implementation is a first vertical slice: a scenario catalog, a
read-only exposure assessment, persisted crisis action plans, execution of
approved automatic actions through existing migration gates, and materialization
of manual/assisted work into SOC cases. The later sections describe the
remaining roadmap explicitly so operators know what is automated today and what
still requires manual handling.

## 1. Crisis scenarios

A cryptographic crisis is not a single event. Janus models several distinct
break scenarios so guidance, prioritization and automation can be specific:

| Scenario ID | What is assumed broken | Typical triggers | Immediate focus |
|---|---|---|---|
| `qday_public_key` | Classical public-key crypto (RSA, ECDSA, ECDH, EdDSA, X25519/X448, DSA, DH) | Cryptographically relevant quantum computer or unexpected classical break | Hybrid/PQC key establishment and signatures everywhere; rotate long-lived keys |
| `rsa_broken` | RSA keys, signatures and key transport | Factoring/implementation breakthrough, side-channel or key-recovery campaign | Replace RSA in TLS, certificates, SSH, JWT/JWKS, code signing and key wrapping; rotate RSA material |
| `sha1_broken` | SHA-1 and MD5 collision resistance | Practical chosen-prefix collision or signature forgery | Re-issue certificates/artifacts with SHA-256+ and PQC signatures; invalidate SHA-1/MD5 integrity checks |
| `tls_downgrade` | Legacy TLS/SSL protocols and ciphers (TLS 1.0/1.1, SSLv3, RC4, 3DES) | Protocol downgrade or implementation vulnerability | Enforce TLS 1.3 with AEAD suites and hybrid X25519MLKEM768 |
| `custom` | Operator-declared algorithm list | Vendor zero-day, regulator alert, algorithm-specific cryptanalysis | Contained scope defined by the operator with generic replacement guidance |

Related scenarios that a complete program should also prepare for:

- **Harvest-now, decrypt-later (HNDL):** traffic captured today can be decrypted
  later if long-lived confidentiality data uses classical key exchange. The same
  `qday_public_key` exposure list applies, but prioritization should weight data
  retention lifetime; long-lived confidentiality flows move first.
- **Supply-chain/signing break:** a code-signing key or build system is
  compromised. Detection and replacement span artifact signing, provenance and
  SBOMs rather than endpoint TLS configuration.
- **CA/PKI trust failure:** a root or intermediate CA is distrusted or
  compromised. Response is certificate inventory, re-issuance and trust-store
  rollout rather than algorithm migration alone.

A practical program prepares for these before a crisis: maintain an accurate
service/owner/criticality catalog, know which assets implement which services,
keep agent coverage high, pre-approve migration profiles, and rehearse waves and
rollback.

## 2. Stakeholders and what they need

| Stakeholder | Questions during a crisis | What Janus provides |
|---|---|---|
| Executive / CISO | Which business services are exposed, how critical, who owns them, what is the plan and ETA? | Business-service rollup ranked by priority, owners, containment steps, action counts by automation mode and progress |
| SOC / incident commander | What do we contain now, what is already in flight, what needs a case/ticket? | Scenario containment checklist, open findings/active migrations, persisted plans, SOC cases for manual/assisted work |
| Platform / SRE / crypto owner | What can agents fix now, what is blocked and why? | Per-finding action rows with `auto` / `assisted` / `manual` classification, reasons, target algorithms, recommended steps, migration command links |
| Application / service owner | What code, config or vendor change belongs to me? | Owner/business-service attribution, prioritized manual actions with concrete replacement guidance and verification steps |
| Auditor / compliance | What did we decide, run and verify? | Tenant-scoped audits (`CRISIS_PLAN_CREATE`, `CRISIS_PLAN_STATUS`, `CRISIS_ACTION_STATUS`, `CRISIS_PLAN_EXECUTE`, `CRISIS_PLAN_CASES_CREATE`), plan JSON snapshots in DSAR export/purge |
| Machines, AI agents and LLM workflows | How do I read the plan deterministically and know what is safe to execute? | Stable JSON contract (`janus-crisis-plan-v1`), explicit priority factors, automation mode/reason, gate-aware execution endpoint and immutable audit |

## 3. Requirements

### Functional

1. **Scenario catalog and custom scenarios:** built-in break scenarios with
   affected/safe algorithm matching, replacement targets and containment steps;
   custom affected-algorithm lists for novel advisories.
2. **Tenant-scoped exposure assessment:** map open findings to assets, asset
   metadata (owner, business service, criticality, lifecycle) and existing
   remediation suggestions; exclude remediated/accepted/false-positive findings
   and decommissioned assets from active scoring; report exclusions.
3. **Business-service presentation:** group affected assets/findings by
   business service, rank services, show owners, criticality, finding severity
   mix, automation readiness and in-flight migration count.
4. **Explainable prioritization:** deterministic 0-100 action priority score
   from business criticality, finding severity and confidence, with explicit
   factor points and P0-P3 labels; service score adds breadth bonus.
5. **Automation classification:**
   - `auto` (deterministic recipe): a versioned, LLM-free recipe matches the
     finding's config class and algorithm/protocol keywords. Deterministic
     recipes take precedence over LLM suggestions.
   - `auto` (approved suggestion): otherwise, an approved, validation-passed
     remediation suggestion exists and the patch target is agent-mutable
     (config file extension allowlist mirrored from the agent).
   - `assisted`: an agent-mutable config file without a recipe or approved
     validated suggestion yet (generate/validate/review a patch first), or a
     validated suggestion awaiting human approval.
   - `manual`: source code, unsupported targets, rejected/failed suggestions or
     non-mutable assets.
6. **Persisted action plans:** save assessment snapshot and actions with status
   lifecycle, change ticket, command/case links, progress counters and plan
   status (`active`, `mitigating`, `resolved`).
7. **Safe automatic execution:** execute only `auto` actions through the
   existing signed-command path. Enforce suggestion approval, maker-checker
   separation (executor must differ from reviewer), maintenance/blackout
   windows, ITSM change-ticket policy, m-of-n approvals, step-up authentication
   for active (`dry_run:false`) execution, and rollback metadata.
8. **Manual work delivery:** group non-auto actions into SOC cases per business
   service (chunked at 50 findings per case), with priority mapped from action
   priority, linked findings, owner and action context in the summary; update
   action status/case links.
9. **Human and machine views:** operator UI panel plus REST/OpenAPI JSON;
   action status tracking and clear error reasons when execution is blocked.
10. **Governance:** tenant isolation (including cross-tenant 404s), audit
    trails for every mutation, and DSAR export/purge coverage of plans/actions.

### Non-functional and safety

- **No new bypass path:** crisis execution must not skip existing controls. A
  crisis changes urgency, not authorization. Active execution still requires
  step-up; maintenance windows, approval policies and change tickets still
  apply and surface as blocked reasons.
- **Deterministic output:** stable ordering (priority rank, finding ID, service
  name) and deterministic matching/prioritization so humans, agents and tests
  observe the same plan.
- **Fail safe:** suggestion/plan/action lookup errors fail closed; unknown
  scenarios and malformed input return 400/404; resolved plans reject new
  execution/case materialization until reopened.
- **Scale:** findings are loaded in 500-row pages up to 5,000 per assessment;
  plans are compact JSON snapshots plus indexed action rows.
- **Explainability:** every action shows why it has its priority, why it is
  automatic or manual, and what the operator should do next.

## 4. Prioritization model

Each matched open finding produces an action score (0-100):

| Factor | Points | Detail |
|---|---|---|
| Business criticality | `low 10`, `medium 20`, `high 30`, `critical 40` | Asset metadata criticality, default medium; service name defaults to `Unassigned` |
| Finding severity | `info 3`, `low 8`, `medium 15`, `high 25`, `critical 35` | Finding severity |
| Finding confidence | `round(confidence * 5)`, max 5 | Only when confidence > 0 |

Priority levels: `P0` ≥ 75 (`immediate`), `P1` ≥ 55 (`high`), `P2` ≥ 35
(`medium`), `P3` < 35 (`low`).

Business-service score = highest action score in the service + breadth bonus
`min(10, (affected_assets - 1) * 2)`, capped at 100, mapped through the same
P0-P3 thresholds. Services are ordered by score, open findings then name;
actions by score, severity, host and finding ID.

Automation classification is a safety decision, not just a convenience hint:
`auto` is reserved for findings with a matched deterministic recipe or an
already validated, human-approved suggestion with a patch the agent is allowed
to apply. Everything else lands in `assisted` (config-file path supported) or
`manual`, and no automatic command is generated for it.

### Deterministic remediation recipes

Versioned recipes remove the LLM-suggestion dependency for well-understood
config classes. Recipe metadata is returned with `GET /api/crisis/scenarios`
(`recipes[]`) and the exact matched recipe payload is persisted on the action
(`recipe_id`, `recipe_version`, `recipe_title`, `recipe_summary`,
`recipe_payload`). Supported recipes (v1):

| Recipe ID | Service | Transformation |
|---|---|---|
| `nginx.tls_protocols` | nginx | Replace active `ssl_protocols` directives with `TLSv1.3` (or supplied `protocols` from TLSv1.2/TLSv1.3), preserving indentation, CRLF/LF and trailing comments |
| `nginx.tls_ciphers` | nginx | Replace active `ssl_ciphers` directives with an AEAD-only cipher list (`ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:!aNULL:!MD5:!RC4:!3DES:!SHA1`) |
| `apache.tls_protocols` | apache | Replace active `SSLProtocol` directives with `all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1` |
| `apache.tls_ciphers` | apache | Replace active `SSLCipherSuite` directives with an AEAD-only cipher list (`ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:!aNULL:!MD5:!RC4:!3DES:!SHA1`), preserving indentation, CRLF/LF and trailing comments |
| `ssh.sshd_crypto_hardening` | ssh | Update existing global `KexAlgorithms`, `Ciphers`, `MACs`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms` directives or add missing ones before the first `Match` block (hybrid `mlkem768x25519-sha256`/`sntrup761x25519-sha512@openssh.com` KEX; no SHA-1/CBC/3DES/DSA/ssh-rsa); refuses partial hardening when a targeted directive appears inside a `Match` block |
| `ssh.pqc_signature_hardening` | ssh | Update/add global `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `CASignatureAlgorithms` and `HostbasedAcceptedAlgorithms` preferring hybrid ML-DSA signatures (`ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`) with modern classical fallbacks (`ssh-ed25519`, ECDSA P-384/P-521, `rsa-sha2-512/256`); preserves comments/CRLF, inserts missing directives before the first `Match` block and refuses targeted directives inside `Match` blocks (requires sshd supporting the listed PQC names; `sshd -t` validation rolls back unknown algorithms on older servers) |
| `java.security_hardening` | java-security | Update or append `jdk.tls.disabledAlgorithms` and `jdk.certpath.disabledAlgorithms` in extensionless `java.security` properties files (hardened TLS/certpath algorithm lists, CRLF/LF and comment preservation; local syntax validation, reload is a no-op requiring a Java process restart; refuses line continuation on target keys) |
| `openssl.config_hardening` | openssl | Update or append `MinProtocol`, `CipherString` and `Ciphersuites` inside an existing OpenSSL config section (default `system_default_sect`), preserving comments/inline comments/other sections and CRLF/LF; local config syntax validation, restart-required reload notice, refuses line continuation on target keys |
| `windows.schannel_disable_legacy` | windows-schannel-policy | Emit Schannel registry DWORD changes disabling SSL 2.0/3.0, TLS 1.0/1.1 and RC4/3DES/DES, enabling TLS 1.2 (uses the existing agent Schannel JSON applier) |
| `windows.trust_store_certificate` | windows-trust-store | Validate a single PEM X.509 `certificate_pem` (no private keys), import it into an allowed Windows store (`LocalMachine\Root|CA|My`, `CurrentUser\Root|CA|My`; default from command `config_path`) and optionally export/remove a superseded `replace_thumbprint` (40 hex chars, spaces/colons allowed) after verifying the imported thumbprint, with post-migration TLS verification and rollback restoring the old certificate from backup on failure |

Nginx/Apache/OpenSSH/Java/OpenSSL recipe payloads are `janus-recipe-v1` JSON documents
(`{"schema":"janus-recipe-v1","recipe_id":"...","version":1,"parameters":{...}}`)
embedded in the signed migration command payload. The agent detects the recipe
document instead of a unified diff, applies the deterministic transformation,
and uses the same backup → atomic write → config validation (`nginx -t` /
`apachectl configtest` / `sshd -t`) → reload → post-migration TLS verification →
rollback-on-failure path as diff-based commands. Precondition failures (missing
or multi-line directive, unsupported protocol, invalid characters, Match-block
conflict) fail before writing and never create a backup. Already-compliant
configs succeed as idempotent no-ops. Active recipe commands still pass
through maintenance/blackout windows, ITSM change-ticket policy, m-of-n
approvals and step-up authentication; dry-run is never gated. Recipe matching
never matches safe PQC algorithm strings, source files or unrelated findings on
mutable config files (for example an RSA certificate finding on `nginx.conf`
does not trigger the TLS-protocol recipe).

Windows trust-store certificate rotation is operator-initiated through the same
signed migration command pipeline (`POST /api/migrations/enqueue` with
`target_service: "windows-trust-store"`, `config_path` default store or the
recipe's `store` parameter, and a `janus-recipe-v1` payload with
`recipe_id: "windows.trust_store_certificate"`, `certificate_pem` and optional
`replace_thumbprint`). The agent validates the PEM X.509 certificate and SHA-1
thumbprint locally (rejecting private keys, multiple certificates and malformed
PEM), computes the expected thumbprint, verifies the imported thumbprint, backs
up/exports the superseded certificate before removal, re-checks store presence
and post-migration TLS verification, and rolls back both the import and old
certificate removal on failure. This brings the catalog to 10 recipes and is
listed in the signed catalog manifest; active rotation still requires approvals,
change-ticket/window gates and step-up authentication.

## 5. API and data model

Schema migrations 119–122 add:

- `crisis_plans`: tenant-scoped plan header, scenario snapshot, summary,
  business-service rollup, status, change ticket, creator, timestamps,
  `schema_version`, and containment policy state (`containment_policy_version`,
  `previous_policy_version`, `containment_activated_at`,
  `containment_activated_by`).
- `crisis_actions`: prioritized action rows linked to a plan, with finding,
  host, business service, owner, criticality, algorithm/target, asset/config
  path/service/profile, automation mode/reason/suggestion, recipe metadata and
  payload, priority score/rank/level/factors, recommended steps, status,
  command/case links, last error and verification metadata (`verified_at`,
  `verified_by`, `verification_note`).

Endpoints (all tenant-scoped):

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/api/crisis/scenarios` | any authenticated | Built-in scenario catalog, deterministic recipe catalog (`recipes[]`) and `schema_version` |
| POST | `/api/crisis/assess` | operator/admin | Read-only assessment and draft action plan from `scenario_id` or custom `affected_algorithms`/`title` |
| GET | `/api/crisis/plans` | operator/admin | List tenant crisis plans with progress counters (`X-Total-Count`) |
| POST | `/api/crisis/plans` | operator/admin | Assess and persist a crisis plan (optional `title`, `change_ticket`); audit `CRISIS_PLAN_CREATE` |
| GET | `/api/crisis/plans/{plan_id}` | operator/admin | Plan detail with prioritized actions, progress and links |
| PUT | `/api/crisis/plans/{plan_id}` | operator/admin | Update plan status (`active`, `mitigating`, `resolved`); audit `CRISIS_PLAN_STATUS` |
| PUT | `/api/crisis/plans/{plan_id}/actions/{action_id}` | operator/admin | Update action status (`open`, `in_progress`, `blocked`, `done`, `dismissed`) and optional `last_error`; audit `CRISIS_ACTION_STATUS` |
| POST | `/api/crisis/plans/{plan_id}/execute` | operator/admin | Execute selected/all `auto` actions as signed migration commands; `{dry_run?: bool=true, change_ticket?, action_ids?}`; active requires step-up; audit `CRISIS_PLAN_EXECUTE` |
| POST | `/api/crisis/plans/{plan_id}/containment/activate` | operator/admin | Create and activate an emergency tenant policy profile `crisis-<plan_id>` denying the scenario's affected algorithms (merged with the current profile's deny list), record previous version/actor/time on the plan; audit `CRISIS_CONTAINMENT_ACTIVATE` |
| POST | `/api/crisis/plans/{plan_id}/containment/revert` | operator/admin | Restore the recorded previous policy version and clear containment state; refuses if the active policy was changed externally; audit `CRISIS_CONTAINMENT_REVERT` |
| POST | `/api/crisis/plans/{plan_id}/verify` | operator/admin | Re-check tenant findings and linked migration states; update action status/verification metadata, reopen regressions, auto-resolve the plan when every action is done/dismissed; audit `CRISIS_PLAN_VERIFY` |
| POST | `/api/crisis/plans/{plan_id}/notify` | operator/admin | Dispatch a crisis event (`summary`/`containment`/`verification`) to the tenant's notification routes (chat, email, webhook, SIEM, Jira/ServiceNow); optional `route_ids`, `ignore_dedup`, `dry_run`; audit `CRISIS_PLAN_NOTIFY` |
| POST | `/api/crisis/plans/{plan_id}/cases` | operator/admin | Create SOC cases for non-auto actions grouped by business service; optional `{business_services?}` filter; audit `CRISIS_PLAN_CASES_CREATE` |

The response JSON carries `schema_version: "janus-crisis-plan-v1"`. Plans
include scenario, summary, business services, actions, and progress
(`open`, `in_progress`, `blocked`, `done`, `dismissed`, `auto_with_command`,
`with_case`). Action rows include `priority_level`, `priority_label`,
`priority_factors`, `automation`, `automation_reason`, optional
`suggestion_id`, deterministic recipe metadata (`recipe_id`, `recipe_version`,
`recipe_title`, `recipe_summary`, `recipe_payload`), `recommended_steps`,
`status`, `command_id`, `case_id` and `last_error`.

### Execution semantics

- `dry_run` defaults to `true`; active execution (`dry_run:false`) requires a
  valid `X-Janus-Step-Up` token (disabled only in development when auth is
  disabled).
- Each `auto` action with `recipe_id` is enqueued as a signed migration command
  carrying its persisted deterministic recipe payload (`CRISIS_RECIPE_ENQUEUE`
  audit with recipe id/version/host/service/config/command/dry-run/change
  ticket/approval status). Other `auto` actions re-read the latest suggestion
  and call the shared suggestion-apply path. The executor must differ from the
  approving reviewer and the suggestion must still be approved and validated;
  otherwise the action is marked `blocked` with the HTTP status/reason
  recorded.
- Maintenance/blackout windows, tenant change-ticket policy and m-of-n approval
  policy apply unchanged; blocked actions stay auditable and can be retried.
- Re-running execution skips actions that already have a command in progress
  or done; explicit `action_ids` limited to 100 entries can target a subset.
- Case materialization excludes `auto` actions and actions already linked to a
  case/done/dismissed, groups remaining actions per business service, chunks at
  50 findings per case (titles suffixed `(1/2)`, `(2/2)` when chunked), maps
  P0→critical, P1→high, P2→medium, P3→low, and queues cases as `incident`.

### Crisis containment policy activation

`POST /api/crisis/plans/{plan_id}/containment/activate` performs emergency
policy containment without waiting for a code change:

1. The current active tenant policy profile is snapshotted as
   `previous_policy_version` on the plan.
2. A tenant policy profile `crisis-<plan_id>` is created as a copy of the active
   profile with `denied_algorithms` set to the scenario's affected algorithm
   patterns merged with any existing deny list (deduplicated
   case-insensitively). The profile is persisted with a `crisis_containment`
   revision and activated for the tenant.
3. Matching telemetry assessments now emit additional critical findings:
   - `JANUS-CONTAIN-001` for components whose algorithm matches the deny list;
   - `JANUS-CONTAIN-002` for network observations whose TLS version, cipher,
     named group or signature algorithm matches.
   Safe PQC patterns (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `X25519MLKEM`, `MLKEM`) are
   never matched, so a broad pattern such as `DSA` does not flag `ML-DSA`.
4. Plan fields `containment_policy_version`, `previous_policy_version`,
   `containment_activated_at` and `containment_activated_by` record state;
   activation audits `CRISIS_CONTAINMENT_ACTIVATE` and broadcasts
   `policy_switched`.

`POST /api/crisis/plans/{plan_id}/containment/revert` restores the recorded
previous policy version, clears the plan containment fields and audits
`CRISIS_CONTAINMENT_REVERT`. Revert refuses (`409`) when no containment policy
is active, when the previous profile no longer exists, or when the tenant's
active policy changed externally after activation (to avoid overwriting an
operator's newer policy decision). Activation is refused (`409`) on resolved
plans or when containment is already active for the plan. The Crisis Response
UI shows containment state and offers Activate/Revert actions plus an Active
traffic blocking panel in the plan view: it displays the deterministic policy
version, containment/effective status and normalized rule table, and (for
operator/admin on unresolved plans) an editor to add, edit, remove, reset and
save CIDR/direction/protocol/port rows; server validation errors appear inline
while keeping the draft, and containment/status changes refresh the effective
state.

### Agent runtime containment enforcement

Agents receive the active tenant policy's `policy_version` and
`denied_algorithms` through `GET /api/agent/config` on every config poll,
independent of whether a server-side scan-config override (`configured`) is
saved. The agent validates and normalizes the list (at most 64 patterns,
128 characters each, no control characters, case-insensitive dedupe), applies
it as `containment_policy_version`/`denied_algorithms`, and rejects invalid
updates without clearing the active policy. Reverting the tenant policy pushes
the new profile version with an empty deny list and clears it. Local
`janus-agent.toml` may also set `denied_algorithms` for offline/air-gapped use.

Enforcement points:

- Local `janus-agent check` and local HTML/SARIF reports run
  `assess_with_denied` and emit critical `JANUS-CONTAIN-001` (component
  algorithm) and `JANUS-CONTAIN-002` (network TLS parameter) findings mirroring
  the server rules while skipping safe PQC tokens (`ML-KEM`, `ML-DSA`,
  `SLH-DSA`, `X25519MLKEM`, `MLKEM`). The server dedupes identical containment
  findings during upload.
- The agent mutation engine refuses signed migration commands whose
  `target_kem` or `target_signature` matches a denied pattern (safe PQC tokens
  remain allowed, so a `DSA` deny list does not block `ML-DSA` targets).
- Unified-diff patches are scanned for newly introduced denied algorithms in
  non-comment lines before dry-run acceptance or writing. Pre-existing
  unchanged denied lines, negated cipher exclusions (`!RSA`/`-RSA`) and safe
  PQC tokens are allowed; deterministic `janus-recipe-v1` recipes are
  server-authored signed transformations that stay subject to target checks but
  are not line-scanned.

Runtime containment now covers local detection findings, command-target refusal,
diff-change refusal, tenant-configured automatic trigger rules (with an
optional auto-containment policy switch and background evaluation worker), and
server-driven agent quarantine: active quarantine state/reason is pushed via
`/api/agent/config`, causing the agent to skip scans, ignore scan requests,
skip update/rollback actions and refuse active mutations while still
heartbeating/config-polling so release is picked up promptly.

### Active traffic blocking / firewall enforcement

Plans can carry operator-defined firewall block rules through `GET/PUT
/api/crisis/plans/{plan_id}/traffic-blocks`. Rules are validated on the server
(`cidr`, optional `direction` inbound/outbound/both default both, optional
`protocol` any/tcp/udp default any, optional `port` 0 = all, non-zero requires
tcp/udp; at most 64 rules). CIDRs are canonicalized, deduplicated and sorted;
over-broad ranges below /8 IPv4 or /16 IPv6, and unspecified, loopback,
link-local, multicast and IPv4-mapped IPv6 ranges are rejected to prevent
accidental self-lockout. Rules stay staged (`effective:false`) until the plan's
crisis containment is active and the plan is unresolved; resolving the plan or
reverting containment removes them from the effective policy while preserving
the staged rules. `PUT` audits `CRISIS_TRAFFIC_BLOCKS_UPDATE`.

The agent-facing policy is the deterministic merge of all unresolved contained
plans for the host tenant, delivered on every `GET /api/agent/config` as
`traffic_policy_version` (`crisis-traffic-<16 hex>`, or `crisis-traffic-none`
when empty) plus `traffic_blocks[]`. Agents validate and normalize the rules
again, reject invalid updates while keeping the active policy, and reconcile
the host firewall only when the effective version changes:

- **Linux:** an atomic `nft -f -` table replacement for `inet janus_crisis`
  with `input`/`output` filter chains containing `counter drop` rules
  (source address for inbound, destination address for outbound, optional
  tcp/udp dport or protocol match). Cleanup deletes the table. Requires the
  `nft` binary and root/`CAP_NET_ADMIN`.
- **Windows:** PowerShell removes rules in the dedicated
  `JanusCryptoBOM Crisis Traffic Block` firewall group and recreates
  `New-NetFirewallRule` block rules (`-RemoteAddress`, `-Protocol`,
  `-LocalPort` inbound / `-RemotePort` outbound, `-Profile Any`). Cleanup
  removes the group's rules. Requires an elevated agent.
- **macOS:** `pfctl -a com.apple/janus_crisis -f -` atomically replaces rules
  in the dedicated `com.apple/janus_crisis` pf anchor with inbound/outbound
  `block drop ... quick` rules (`inet`/`inet6`, optional `proto tcp|udp`,
  inbound `from <cidr> to any [port]`, outbound `from any to <cidr> [port]`);
  cleanup flushes the anchor with `pfctl -a com.apple/janus_crisis -F rules`
  without touching unrelated pf rules. Requires root and PF enabled
  (`pfctl -e`); the default macOS `/etc/pf.conf` `anchor "com.apple/*"`
  wildcard evaluates the anchor, while custom `pf.conf` must reference an
  equivalent anchor explicitly. Existing PF states for blocked peers may need
  `pfctl -k <cidr>` for immediate enforcement.
- **Other platforms:** unsupported; reconciliation logs a clear error.

The applied policy version is recorded in a marker file next to the agent
SQLite cache so restarts skip re-applying identical rules, failed versions are
not retried on every config poll (retried after a config version change or
agent restart), and an empty effective policy removes previously installed
rules. Failures are logged and do not block heartbeat/config polling.

The Crisis Response tab's **Active traffic blocking (firewall)** panel shows
the current policy version, staged/effective badge and rule table, and lets
operators/admins add or remove rules and save them; resolved plans show a
reopen note instead of the editor.

Additional OS firewall backends, broader direct containment commands and
event-driven triggers tied to live monitoring alerts remain roadmap work.

### Signed recipe catalog manifest

`GET /api/crisis/recipes/manifest` returns the deterministic remediation recipe
catalog as strict `janus-recipe-catalog-v1` JSON without executing anything:
`catalog_json` is canonical JSON (`schema_version` + `recipes[]` from
`internal/recipes`), `sha256` is its digest, `catalog_version` is
`recipes-<sha256[:16]>`, and `signature` is hex HMAC-SHA256 over the exact
`catalog_json` bytes using the server command signing key (`key_source:
command_signing_key`, `signature_algorithm: hmac-sha256`). If no command signing
key is configured the endpoint returns `503` rather than an unsigned manifest.
Requests other than GET return `405`.

### Pre-crisis drills

`POST /api/crisis/drills` runs a tabletop drill for a built-in or custom
scenario using the same request body as `/api/crisis/assess`. It runs the
assessment without creating a plan, queueing commands, sending notifications
or changing policy, stores a snapshot in `crisis_drills` (migration 134) for
history/export, and returns a `janus-crisis-drill-v1` report with the
assessment and readiness checks:

- `active_assets` — tenant has active assets (fail when none).
- `affected_exposure` — open findings match the scenario (warn when none).
- `ownership` — every affected business service has owner metadata (warn when
  services lack owners).
- `action_plan` — prioritized actions were generated (warn when empty).
- `automation_paths` — deterministic recipe or reviewed suggestion actions are
  available (warn otherwise).
- `active_policy` — active tenant policy resolves (fail if missing) and has
  containment deny patterns (warn when empty).
- `notification_routes` — at least one enabled notification route exists
  (fail when none; reports enabled route count and channels).

`readiness.ready` is true only when all checks pass; `status` is `ready` or
`gaps`, `score` is the percentage of passing checks, and `gaps` lists non-pass
check details. Each drill is audited as `CRISIS_DRILL_RUN` with
`drill_id`/`plan_id=none` and outcome counts. `GET /api/crisis/drills` lists
tenant drill summaries newest first (`limit` 1-100, default 20);
`GET /api/crisis/drills/{drill_id}` returns the stored report;
`GET /api/crisis/drills/{drill_id}/export` downloads it as
`crisis-drill-<id>.json` and audits `CRISIS_DRILL_EXPORT`. Drill history is
included in tenant DSAR export and removed by tenant purge. The Crisis
Response UI adds a **Run tabletop drill** action, readiness check/gap display,
recent-drill history with View/Export and a Download JSON action.

### Automatic containment triggers

Operator/admin tenant rules under `/api/crisis/triggers` evaluate open tenant
findings with the same scenario matching and assessment engine used by crisis
plans. Each rule targets either a built-in `scenario_id` or custom
`affected_algorithms` (not both), plus:

- `min_severity` (1-5, default 5) and `min_findings` (1-1000, default 1):
  number of matched open actions at or above the severity threshold needed to
  trigger.
- `auto_contain` (default false): activate a containment policy profile for
  the created plan using the standard snapshot/merge/audit/policy-switch path.
- `cooldown_minutes` (0-10080, default 60): minimum time between triggers after
  `last_triggered_at`.
- `enabled` (default true) and optional `title` override for the plan.

`GET/POST /api/crisis/triggers` and `GET/PUT/DELETE
/api/crisis/triggers/{rule_id}` manage rules (unique name per tenant; partial
PUT updates preserve omitted fields; audits `CRISIS_TRIGGER_SAVE`/`DELETE`).
`POST /api/crisis/triggers/{rule_id}/evaluate` runs one rule immediately and
returns a `janus-crisis-trigger-v1` outcome (`status` `triggered`/`skipped`,
matched/threshold counts, `plan_id`, containment policy or error). Skip reasons
are `disabled`, `cooldown_active`, `active_plan_exists` (any non-resolved plan
for the same scenario) and `threshold_not_met`.

When triggered, the rule creates a crisis plan from the current assessment
(with its prioritized actions and business-service rollups), optionally
activates containment, records `last_triggered_at`/`last_plan_id`, audits
`CRISIS_TRIGGER_FIRE`, and broadcasts `crisis_triggered`. The background worker
(`JANUS_CRISIS_TRIGGER_INTERVAL`, default `1m`, `<=0` disables) evaluates due
enabled rules (bounded to 200 per pass) as actor `crisis-trigger`. Telemetry
ingestion also invokes live tenant trigger evaluation immediately after a
payload is stored (`StreamTelemetry` hook, throttled to once per 5 seconds per
tenant, tracked for graceful drain), so newly arrived matching findings can
create plans and optionally activate containment without waiting for the next
worker tick; the periodic worker remains the fallback. Rules are included in
tenant DSAR export and purge. The Crisis Response UI adds a **Crisis
containment triggers** section to create/edit/toggle/delete rules, choose
built-in or custom scenarios, set thresholds/cooldown/auto-containment,
evaluate rules now and inspect the outcome and last-triggered plan.

### Advisory crisis narrative with guardrails

`POST /api/crisis/plans/{plan_id}/narrative` (operator/admin) returns an
advisory `janus-crisis-narrative-v1` narrative for a stored plan. It is
designed for incident-commander communication and is never an authority to
execute commands, activate policy or bypass gates (`advisory_only: true`,
`human_review_required: true`, no state mutation).

- **Bounded evidence:** server-side plan snapshot only (plan/scenario/status,
  progress and summary counts, containment state, top 10 business services and
  top 20 actions with clipped strings; max 64 KiB) plus an
  `allowed_citation_ids` list built from plan/scenario/service/finding/action
  and containment IDs.
- **Policy gates:** honors the tenant `llm_analysis` feature flag, LLM
  processing consent and data-residency checks before generating anything.
- **LLM guardrails:** the configured tenant LLM provider receives only
  DLP-sanitized evidence in the user turn inside `<untrusted_evidence>`
  delimiters under the versioned `crisis-narrative` prompt (v1.1, which adapts
  framing to `evidence.audience`). Injection
  markers are detected and flagged; output is rejected unless it is valid JSON
  with a non-empty summary (<=1200 chars), 1-8 risks (<=240 chars), 1-10 next
  steps (<=300 chars) and 1-20 citations all present in
  `allowed_citation_ids`; output is DLP-sanitized again and rejected if it
  contains injection-like instructions. Token/budget/rate guards use the
  shared LLM service limits.
- **Deterministic fallback:** when the provider is disabled or any provider or
  validation error occurs, Janus returns a deterministic narrative built only
  from plan counts/status/services/containment and allowed citations
  (`source: deterministic_fallback`, `fallback_reason: llm_disabled|llm_error`)
  so operators still get grounded guidance.
- **Audience variants:** `executive` (default), `technical` and `regulatory`
  audiences are selectable via JSON `{audience}` or `?audience=`. The
  audience is validated (invalid value/JSON returns `400`, bodies over 64 KiB
  return `413`), included in the bounded evidence and response, and used by
  both the LLM prompt and deterministic fallback to produce distinct framing
  grounded in the same plan snapshot while keeping identical citation
  validation and advisory-only guardrails.
- **Metadata:** `evidence_sha256`, optional LLM `input_hash`/`output_hash`,
  model, tokens, latency and a `guardrails` object (`bounded_evidence`,
  `max_evidence_bytes`, `dlp_sanitized`, `injection_detected`/marker count,
  `llm_attempted`, `llm_validated`, `schema_valid`, `citations_valid`,
  `citation_count`, prompt name/version). `CRISIS_NARRATIVE` is audited with
  source/model/guardrail counts.
- **Persistence, manual editing and reviewer sign-off:** each generated
  narrative is stored in `crisis_narratives` (migrations 136-137) with
  audience, source/model, full report JSON, `review_status` default
  `pending_review`, created_by/at and edit metadata (`edited_by`/`edited_at`/
  `edit_count`; DSAR export + tenant purge). `GET
  /api/crisis/plans/{plan_id}/narratives` lists summaries newest first
  (`limit` 1-100), `GET /api/crisis/narratives/{narrative_id}` returns the
  stored report and review state, and `POST
  /api/crisis/narratives/{narrative_id}/review` records `approved`/`rejected`
  with an optional note (required when rejecting, <=500 chars, no control
  chars), reviewed_by/reviewed_at and `CRISIS_NARRATIVE_REVIEW` audit.
  Operator/admin `PUT /api/crisis/narratives/{narrative_id}` manually replaces
  `executive_summary` (<=1200 chars), `key_risks` (1-8, <=240 chars each) and
  `recommended_next_steps` (1-10, <=300 chars each) with optional edit note
  (<=500 chars, no controls), normalizing whitespace and dropping duplicate
  items while preserving source/model/audience/citations/guardrails; edits
  increment `edit_count`, store a snapshot in `crisis_narrative_revisions`,
  reset reviewer sign-off to `pending_review` and audit
  `CRISIS_NARRATIVE_EDIT`. `GET
  /api/crisis/narratives/{narrative_id}/revisions` lists edit snapshots newest
  first (`limit` 1-100), and revisions are included in DSAR export/purge.
  Review state does not alter the stored text or plan/action state.
- **UI:** Crisis Response saved-plan actions include an audience selector and
  **Generate narrative**, rendering audience, source/model/fallback, narrative
  id, review status, edited metadata, executive summary, key risks, next
  steps, citations, guardrail summary, inline manual edit form, revision
  history and review note/Approve/Reject controls with reviewer metadata.

### Per-priority SLA timers

Every crisis action returned by plan detail/create/update/action-update,
containment and verification responses carries computed SLA metadata (no schema
migration; timers derive from the plan snapshot and tenant case SLA policies):

- Priority mapping: `P0` → `critical` (default 4h), `P1` → `high` (default
  24h), `P2` → `medium` (default 72h), `P3` → `low` (default 168h). A tenant
  `case_sla_policies` override with `resolution_hours > 0` replaces the default
  for that priority bucket.
- `sla_hours` is the effective resolution window, `sla_due_at` is
  `plan.created_at + sla_hours`, and `sla_breached` is true only for
  non-`done`/non-`dismissed` actions past `sla_due_at`. The plan progress
  counter `progress.sla_breached` counts currently breached actions.
- The Crisis Response UI progress line shows the breached count and each
  action row shows either `SLA due <time> (<hours>h)` or a highlighted
  `SLA breached (due <time>)` badge.
- `/metrics` emits `janus_crisis_sla_breached_actions{tenant}` using the same
  defaults/override rules (SQL join on `case_sla_policies`); the bundled
  `JanusCrisisSLABreached` alert points to the
  `Crisis action SLA breached` runbook.
- `docs/SLO.md` defines suggested crisis SLOs/error-budget policies for action
  SLA adherence, auto-remediation queue freshness, open-plan timeliness and
  containment hygiene using these metrics.

### Crisis portfolio aggregation

`GET /api/crisis/portfolio` (operator/admin) returns a tenant-scoped
SQL-aggregated `janus-crisis-portfolio-v1` view designed for large fleets
without loading every plan/action row into application memory:

- **Summary:** plan totals by status (`active`/`mitigating`/`resolved`) and
  severity (`critical`/`high`), open plans, containment-active plans, oldest
  open plan age, action totals by status and automation (`auto`/`assisted`/
  `manual`), open/blocked/verified actions, SLA-breached non-terminal actions
  (using the same priority defaults and tenant `case_sla_policies` overrides as
  plan enrichment), and distinct linked/open linked cases.
- **Service rollup:** open (non-resolved) plans are aggregated by business
  service from snapshot findings/assets plus live action workloads, returning
  open/critical/high findings, affected assets, action totals/open/blocked/done,
  auto actions and SLA breaches. Services are sorted by open actions, open
  findings, criticality and name, capped at 100 with `services_truncated`.
- **UI:** the Crisis Response tab renders portfolio summary cards (plans,
  actions, SLA/verified, linked cases, automation mix) and the top services
  table, refreshed with the plan list.

### Verification and auto-close loop

`POST /api/crisis/plans/{plan_id}/verify` re-evaluates every action against
current tenant findings and linked migration command state, persisting
`verified_at`, `verified_by` and `verification_note` on actions (migration 122):

- **Finding closed** (`remediated`, `resolved` or no longer reported by scans):
  action becomes `done`, linked errors clear, and the note records the finding
  state plus linked migration outcome (`succeeded`, or prior failure/rolling
  back details if the finding closed anyway).
- **Regression**: a `done` action whose finding is still reported/open is
  reopened to `open` (`outcome=reopened`) for follow-up.
- **Linked command failed or rolling back**: action becomes `blocked` with
  `last_error` recording the command ID, state and agent error (truncated to
  500 chars); note references the still-open finding.
- **Command pending/locked/applying/validating**: action is `in_progress` with
  the command state in the note and prior errors cleared.
- **Command succeeded but finding still open**: action is `in_progress`; a
  dry-run command notes that an active command and re-scan are required, while
  an active command notes re-scan is required.
- **Post-migration TLS handshake correlation**: when a linked migration
  carries agent-reported `observed_tls`, verification compares the observed
  protocol, cipher suite, named group and signature algorithm against the
  scenario's affected algorithms (using the same case-insensitive safe-PQC
  exemptions) and treats cleartext as a risk. Any match blocks the action with
  `tls_risk` and `last_error`, even if the finding closed or the command
  succeeded, and exposes `observed_tls`/`tls_risk` on the verify result; a safe
  TLS 1.3/PQC-hybrid handshake clears the risk and allows normal verified or
  in-progress outcomes.
- **Canary wave verification correlation**: verification also loads tenant wave
  plans (`GetWavePlans`) and maps their `canary_targets` to action hosts
  (`canary_wave_plan_id`, `canary_decision`). A host in a completed/promoted
  canary wave records positive `promoted` evidence and appends a note; an
  evaluated active wave records `pending` without blocking. A host in a
  rolled-back canary wave (or `auto_rolled_back` decision) records `canary_risk`
  with the wave/decision/rollback reason and blocks the action with
  `last_error` and a canary-correction note, even when the finding closed or
  the linked migration succeeded. Other tenants' wave plans never correlate.
- **Background verification**: the server runs a periodic worker
  (`JANUS_CRISIS_VERIFY_INTERVAL`, default 5m, `<=0` disables) that selects open
  (`active`/`mitigating`) plans with at least one non-dismissed action whose
  `verified_at` is null or older than the interval (oldest plans first, up to
  100 per pass) and runs the same verification logic per plan tenant under
  actor `crisis-verifier`, auditing `CRISIS_PLAN_VERIFY`. Freshly verified plans
  and resolved plans are skipped until the interval elapses or a regression
  reopens an action; the manual `POST .../verify` endpoint shares the same
  logic.
- **Manual/no command**: open findings keep the action's existing status
  (`open`, `blocked` preserving `last_error`, or `in_progress`); a missing linked
  command is reported in the result note; `dismissed` actions are terminal and
  not changed.
- Finding states accepted as risk (`accepted_risk`) or false positive
  (`false_positive`) do not auto-close a crisis action; only actual remediation
  or disappearance from scans does (operators can dismiss an action explicitly).
- When every action is `done` or `dismissed` (and the plan has at least one
  action), the plan is automatically moved to `resolved` with `resolved_at`
  and `auto_resolved=true`. Containment policy revert remains explicit.
- Response counts/results: `checked`, `verified`, `blocked`, `in_progress`,
  `reopened`, `open`, `dismissed`, `auto_resolved`, `plan_status`, per-action
  `results` (previous/current status, finding/command state, note) and the
  refreshed `plan`. Verification refuses (`409`) resolved plans and audits
  `CRISIS_PLAN_VERIFY` with counts and auto-resolve flag.

The Crisis Response UI adds **Verify progress** and shows per-action
verification notes/verifier and updated progress.

### Responder notifications, chat, SIEM and ITSM delivery

`POST /api/crisis/plans/{plan_id}/notify` pushes a structured crisis alert
through the same tenant notification routes used for finding alerts (Slack,
Teams, generic webhooks, PagerDuty, Opsgenie, email, Splunk HEC, Elastic,
Microsoft Sentinel, QRadar, Jira and ServiceNow). The request body is optional:

- `event`: `summary` (default), `containment` or `verification`. The event
  selects the alert title/policy rule (`JANUS-CRISIS-PLAN`,
  `JANUS-CRISIS-CONTAINMENT`, `JANUS-CRISIS-VERIFY`) and the dedup identity
  `crisis-<plan_id>-<event>`.
- `route_ids`: optional list (≤50) limiting delivery to specific routes; any
  unknown or cross-tenant route ID returns `404`.
- `ignore_dedup`: bypass the route dedup window for this call.
- `dry_run`: render and return the alert without sending or recording
  deliveries.

The alert severity maps the plan severity (`critical`→5, `high`→4,
`medium`→3, `low`→2) and the description contains plan ID/status/title,
scenario/affected algorithms, affected business-service count, finding and
action progress, containment policy state (version, previous version, actor,
time) and up to five top-priority actions with automation/status. Delivery
uses the existing route gates: disabled routes, routes whose minimum severity
exceeds the alert and deduplicated routes report `skipped` with a reason;
quiet-hours routes queue `pending`; successful sends report `success` with a
delivery ID; transport failures are persisted as `retrying`/`failed` and picked
up by the existing notification retry worker. The response returns
`delivered`/`queued`/`skipped`/`failed` counts and per-route outcomes
(`route_id`, `route_name`, `channel`, `status`, `reason`, `delivery_id`,
`error`); the audit log records `CRISIS_PLAN_NOTIFY` with event, route
selection, counts and dry-run flag.

The Crisis Response UI adds **Notify responders** (summary event) and reports
delivery counts. One-shot dispatch to chat/SIEM/ITSM routes and per-priority
crisis action SLA timers are implemented. Bidirectional ticket status sync also
propagates externally updated Jira/ServiceNow ticket state back into SOC cases
(existing sync worker/manual sync) and from resolved/reopened cases into linked
crisis actions: resolving a case marks open/in-progress/blocked crisis actions
linked via `case_id` as `done` with `verified_by: itsm:<provider>`, a
verification note and timestamp, and auto-resolves completed plans; reopening a
resolved case reopens `done` actions to `open` and reopens resolved plans.
Sync responses include `crisis_actions_updated`, `crisis_plan_ids`,
`crisis_auto_resolved_plans` and `crisis_reopened_plans`, with
`CRISIS_ACTION_ITSM_SYNC` audit; a crisis-sync failure is logged without
failing the case/ticket sync.

## 6. What is implemented now vs roadmap

Implemented in this slice:

- Scenario catalog (`qday_public_key`, `rsa_broken`, `sha1_broken`,
  `tls_downgrade`) plus custom affected-algorithm scenarios.
- Pure assessment engine with business-service rollup, explainable priority,
  automation classification, safe-algorithm exclusion and decommissioned asset
  handling.
- Persisted plans/actions with status/progress tracking, audit events, DSAR
  export/purge and cross-tenant isolation.
- Deterministic remediation recipes (v1: nginx TLS protocols/ciphers, Apache
  TLS protocols/ciphers, OpenSSH crypto hardening, Windows Schannel legacy
  disable) with payload validation, preconditions, idempotent no-ops and
  agent-side backup/validate/reload/rollback; recipe actions classify as `auto`
  without an LLM suggestion.
- Emergency **containment policy activation/revert**: derives a tenant policy
  profile with `denied_algorithms`, activates it for the tenant, emits
  `JANUS-CONTAIN-001`/`002` findings on matching telemetry, records
  previous-policy state on the plan and safely restores it on revert.
- **Agent runtime containment enforcement**: active containment policy is
  pushed to agents through `/api/agent/config`, drives local containment
  findings in `janus-agent check`/local reports, and makes the agent mutation
  engine refuse commands whose target algorithms or diff-introduced config
  lines match denied patterns (safe PQC tokens and exclusions exempt). Agent
  quarantine state/reason is also pushed through `/api/agent/config` for local
  runtime containment: the daemon skips scans/scan requests, blocks signed
  update/rollback actions and refuses mutation commands while still
  heartbeating/config-polling so release takes effect promptly. Active traffic
  blocking attaches validated firewall rules to plans via
  `/api/crisis/plans/{id}/traffic-blocks`, pushes the merged active rule set
  and deterministic `traffic_policy_version` to agents through
  `/api/agent/config`, applies it with Linux nftables, Windows firewall rules or macOS pf
  anchor rules (with a local state marker and no-op/cleanup handling), and clears rules
  when containment is reverted, the plan is resolved or rules are cleared; the
  Crisis Response UI Active traffic blocking panel displays status and edits
  staged rules.
- **Verification and auto-close loop**: explicit and scheduled background
  verification re-checks findings and linked migration states, closes
  remediated actions, blocks failed/rolling-back commands, tracks in-progress
  commands, reopens regressions and auto-resolves completed plans with
  persisted verification notes/actor/time.
- **Per-priority SLA timers**: computed action `sla_hours`/`sla_due_at`/
  `sla_breached` and `progress.sla_breached` from P0-P3 defaults or tenant case
  SLA policy overrides, with UI due/breached indicators.
- **Pre-crisis drills**: tabletop assessments with readiness checks for
  assets, exposure, ownership, action/automation paths, active containment
  policy and notification routing, persisted drill history, tenant-scoped
  view/JSON export and UI pass/gap review, audited with no plan, command,
  notification or policy side effects.
- **Automatic containment triggers**: tenant rules over built-in/custom
  scenarios with severity/count thresholds, cooldown, optional auto-containment
  activation, active-plan dedupe, manual evaluate endpoint, background worker
  (`JANUS_CRISIS_TRIGGER_INTERVAL`) and live throttled evaluation on telemetry
  ingestion, audit and Crisis Response UI rule management/outcomes.
- **Advisory crisis narrative**: bounded, DLP-sanitized plan evidence,
  injection quarantine/detection, strict LLM JSON/length/citation validation,
  audience-aware prompt v1.1 and deterministic fallback for
  executive/technical/regulatory variants, persisted snapshots, manual editing
  with revision history and review reset, reviewer sign-off,
  provenance/guardrail metadata, audit and UI rendering; advisory only and
  never bypasses execution gates.
- **Responder notifications/ITSM/SIEM/chat dispatch**: structured crisis
  summary/containment/verification alerts delivered through tenant
  notification routes with dedup, severity gate, quiet-hours queueing,
  retries, per-route outcomes, dry-run preview and audit.
- **Crisis Prometheus metrics, alerts and dashboard**: per-tenant plan/action
  status counts, active containment plans, auto actions without a queued
  command, critical business services affected by non-resolved plans,
  non-terminal actions linked to SOC cases, oldest active/mitigating plan age
  and SLA-breached action count exposed on `/metrics`; bundled Prometheus
  alert rules with runbook entries and Grafana crisis panels.
- **Crisis portfolio aggregation:** tenant-scoped SQL-aggregated
  `/api/crisis/portfolio` summary, SLA/linked-case counts and top open
  business-service rollup, with Crisis Response UI portfolio cards/table.
- Gate-aware automatic execution of recipe actions and approved suggestions,
  plus SOC case materialization for manual/assisted actions.
- Operator UI tab (Crisis Response) with assessment form, containment steps,
  summary cards, service/action tables (including recipe metadata and
  verification notes), plan lifecycle, containment activate/revert,
  dry-run/active execution with step-up, Verify progress, Notify responders,
  case creation, JSON API and tests.

Next phases (not yet automated):

1. **Runtime containment enforcement expansion:** agent-side local policy
   sync, containment findings, command-target refusal, diff-introduced
   denied-pattern refusal, tenant automatic trigger rules/worker with live
   telemetry evaluation, and server-pushed agent quarantine runtime containment
   (scan/update/rollback/mutation blocking with heartbeat/config polling) are
   implemented, and active traffic-blocking/firewall enforcement is implemented
   for Linux nftables, Windows firewall rules and macOS pf anchor rules pushed
   from contained crisis plans (with cleanup when containment reverts/resolves);
   remaining work is broader direct containment commands and additional OS
   backends.
2. **Additional deterministic recipe classes:** Windows trust-store
   certificate import/rotation is implemented via the signed
   `windows.trust_store_certificate` recipe (single PEM validation, allowed
   store, thumbprint verification, optional old-thumbprint backup/removal and
   rollback); SSH hybrid PQC signature hardening is implemented via
   `ssh.pqc_signature_hardening` (HostKeyAlgorithms/PubkeyAcceptedAlgorithms/
   CASignatureAlgorithms/HostbasedAcceptedAlgorithms preferring
   `ssh-mldsa44-ed25519`/`ssh-mldsa87-p384`); signed recipe catalog manifests,
   Java security properties and OpenSSL config hardening are also implemented.
   Remaining work is automatic finding-to-trust-store targeting, additional
   certificate stores, and SSH host/user key generation and rotation
   orchestration.
3. **Verification expansion:** finding/command verification, plan auto-close,
   scheduled background workers, post-change TLS/PQC handshake correlation and
   wave canary promotion/auto-rollback correlation are implemented; remaining
   work is broader multi-endpoint probe scheduling and external canary health
   sources.
4. **ITSM/SIEM/chat synchronization expansion:** crisis event dispatch to
   Jira/ServiceNow/chat/SIEM routes, per-priority action SLA timers and
   bidirectional ticket/case-to-crisis-action status propagation are
   implemented; remaining work is broader automatic event triggers across
   monitoring sources.
5. **Pre-crisis readiness and drills:** tabletop drills, persisted
   history/export and UI readiness/gap review are implemented; remaining work
   is scheduled what-if assessments, saved baseline plans and TTSA estimates
   per business service.
6. **LLM-assisted planning with guardrails:** advisory narrative summaries,
   key risks and next steps are grounded in the deterministic plan with bounded
   evidence, DLP, injection quarantine, strict schema/citation validation,
   deterministic fallback, audience-aware executive/technical/regulatory
   variants, provenance, persisted snapshots, manual editing with revision
   history, reviewer approve/reject sign-off and UI review/edit controls;
   remaining work is localized prompt packs and publication/distribution
   workflows. LLM output never bypasses execution gates.
7. **Scale and metrics:** crisis-specific Prometheus metrics, alert rules
   (`JanusCrisisContainmentActive`, `JanusCrisisAutoActionsPending`,
   `JanusCrisisBlockedActions`, `JanusCrisisCriticalServices`,
   `JanusCrisisStaleOpenPlan` with runbook entries), Grafana dashboard panels,
   crisis SLO/error-budget definitions and tenant SQL portfolio aggregation
   (`GET /api/crisis/portfolio` + UI) are implemented; remaining work is
   streaming assessment beyond the per-tenant findings page cap and
   multi-endpoint large-fleet breakdowns.
