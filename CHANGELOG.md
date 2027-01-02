# Changelog

All notable changes to Janus CryptoBOM are documented here. The canonical release
version lives in `VERSION.env`.

## Unreleased

### Added

- Public project website, brand system and visual documentation: added a
  dependency-free static GitHub Pages site (`website/`: overview, architecture,
  reference scenarios, searchable docs hub, press kit, 404, responsive
  dark/light CSS, progressive enhancement JS, Open Graph/Twitter metadata,
  sitemap/robots/manifest) deployed by `.github/workflows/pages.yml` with
  `scripts/verify_site.py` validating links, anchors, assets, metadata, feeds
  and public-content guards (also wired into CI and `make site-check`). Added
  deterministic brand assets (`scripts/build_brand_assets.py`:
  `docs/images/brand/` + `website/assets/img/` — hex-lattice/gateway logo mark,
  light/dark wordmarks, app icons/favicon, hero artwork, 1280×640 social
  preview card, README banner) and eight accessible SVG diagrams
  (`scripts/build_diagrams.py`: system architecture, data flow, trust
  boundaries, discovery coverage, safe migration sequence, and illustrative
  fleet-migration/crisis-containment/CI-gate workflows). Added
  `docs/BRAND.md`, `docs/CASE_STUDIES.md`, and `website/README.md`; refreshed
  README with banner, website links, architecture/data-flow diagrams, corrected
  fourteen-view dashboard count, reference workflows and documentation index;
  added visual overview/diagram links to ARCHITECTURE/GUIDE, website link to
  ROADMAP, and website URL to CITATION.cff. Repository metadata updated via
  GitHub API (homepage, description, 19 topics, Pages enabled with workflow
  build type); social preview asset is committed for manual GitHub Settings
  upload because GitHub has no API for that setting.
- Migration m-of-n approvals panel localization (JT-058): translated
  `MigrationApprovalsPanel` heading/description, active policy/off status with
  localized required count, policy form label/aria/save/remove actions,
  admin-required notice, filter label/aria/options and refresh control,
  approvals table aria/headers, loading/empty states, target line and change
  ticket labels, localized approval-count/status summary, decided/own-command/
  your-vote notices, note aria/placeholder, approve/reject aria and buttons,
  saved/removed/recorded/approved/rejected/vote/admin status and error messages
  with 47 new keys across `en`/`fa`/`zh`/`es` plus typed union. Tests:
  `ui/tests/i18n-migration-approvals.spec.ts` covers en/fa/es/zh policy/filter/
  table/vote flows, localized counts/statuses and non-admin notice with Persian
  axe serious/critical zero; existing migration-approvals spec passes; build
  entry 252,684 B gzip / all JS 317,173 B within budgets. Docs
  ACCESSIBILITY/ARCHITECTURE/GUIDE/PERFORMANCE/CHANGELOG updated.
- External PKI/KMS inventory keyset pagination (JT-054): `GET
  /api/pki/certificates` and `GET /api/kms/keys` now accept optional validated
  `limit` 1-500 (default 500, matching the sync caps so existing clients still
  receive the full cached inventory) and opaque versioned base64url `cursor`
  tokens from `X-Next-Cursor`, keeping `X-Total-Count` as the full cached
  total and returning `X-Next-Cursor` while more rows remain. PKI ordering is
  expiry ASC NULLS LAST with serial/provider tie-breakers; KMS ordering is
  key_id/provider; both return 400 on invalid limit/cursor. Added cursor
  encode/decode helpers and multi-page handler tests covering equal-expiry,
  unknown-expiry, duplicate key_id across providers, tenant isolation,
  deterministic cursors and validation matrix. OpenAPI/API_REFERENCE/GUIDE
  updated.
- Tenant LLM Configuration panel localization (JT-058): translated
  `TenantLLMConfigPanel` heading/description, source badge (tenant override/
  server env), admin-required notice, loading state, enable/air-gapped
  checkboxes, API-key configured/hidden vs not-configured and updated-by
  status, capability-mode labels/options and aria, base-URL/API-key/clear-key/
  keys-help/provider-region/models/request/token/tenant-user/cost/timeout
  labels and aria with localized placeholders, save/remove-override actions,
  saved/removed statuses and unavailable/save-failed/remove-failed error
  messages with 57 new keys across `en`/`fa`/`zh`/`es` plus typed union.
  Raised reviewed asset budgets for remaining four-locale catalog completion:
  entry JS 255→270 KB, all JS 320→360 KB, dist gzip 340→375 KB, dist raw
  1.5→1.7 MB (CSS unchanged; rationale in `docs/PERFORMANCE.md`; build entry
  252,185 B gzip / all JS 314,674 B). Tests:
  `ui/tests/i18n-tenant-llm.spec.ts` covers en/fa/es/zh controls, save/remove
  statuses and non-admin notice plus Persian axe serious/critical zero;
  existing tenant-llm-config spec passes. Docs
  ACCESSIBILITY/ARCHITECTURE/GUIDE/PERFORMANCE/CHANGELOG updated.
- Agent Update Rollout panel localization (JT-058): translated
  `AgentUpdatePolicyPanel` heading/description, updated-by and loading state,
  channel/rollout-percent/maintenance start-end labels and aria, pause
  checkbox label/aria, target-group legend/empty/aria labels, staged-ring
  legend/help/name/percent/group/catch-all/selected-count/up/down/remove/add
  controls, ring promotion coverage/failure labels/aria/help, save action,
  admin-required notice, version-inventory heading/empty/list aria and
  localized count, plus unavailable/saved/save-failed status messages with 42
  new keys across `en`/`fa`/`zh`/`es` plus typed union (group names, version
  strings and server policy data remain API-defined). Tests:
  `ui/tests/i18n-update-policy.spec.ts` covers en/fa/es/zh controls, staged
  rings, localized counts/status and non-admin notice with Persian axe
  serious/critical zero; existing agent-update-policy spec passes; build
  entry 251,710 B gzip / all JS 311,732 B within budgets. Docs
  ACCESSIBILITY/ARCHITECTURE/GUIDE/PERFORMANCE/CHANGELOG updated.
- Fleet Health panel localization (JT-058): translated `FleetHealthPanel`
  heading/refresh control, agent/healthy/stalled/alert/quarantined summary
  labels with localized numbers, quarantine reason label/placeholder,
  alerts list aria label and empty state, unknown-OS placeholder, localized
  quarantined/healthy/attention status labels, quarantine reason line,
  quarantine/release aria and button labels, diagnostic-bundle aria/button and
  localized load/quarantine/release/bundle success and error messages with 31
  new keys across `en`/`fa`/`zh`/`es` plus typed union (server-provided alert
  rules/severities/messages and agent metadata remain API-defined). Tests:
  `ui/tests/i18n-fleet-health.spec.ts` covers en/fa/es/zh summary/alerts/
  quarantine-release/bundle flow and Persian axe serious/critical zero;
  existing fleet-health spec passes; build entry 251,353 B gzip / all JS
  308,913 B within budgets. Docs ACCESSIBILITY/ARCHITECTURE/GUIDE/CHANGELOG
  updated.
- Data lifecycle admin panel and step-up form localization (JT-058):
  translated `AdminDataLifecyclePanel` heading/description with tenant slot,
  refresh/loading states, legal-hold active/inactive badges and explanatory
  copy with reason/blocking/guidance, retention-days label/help, auto-purge
  checkbox, save/purge/confirm-purge/cancel controls and localized saved/
  purged/failed statuses with localized numbers, purge confirmation warning,
  tenant lifecycle status heading (localized unknown), DSAR/ROPA/audit-pack
  download buttons and opened/failed statuses, archive/restore controls and
  confirmation copy with tenant/action slots, localized confirm tenant input/
  applying/confirm buttons, backup/restore heading and guidance; translated
  shared `StepUpForm` form/heading/help, password/authenticator code labels/
  aria, verifying/confirm buttons and cancel action with 63 new keys across
  `en`/`fa`/`zh`/`es` plus typed union (backup/restore shell commands remain
  canonical). Tests: `ui/tests/i18n-admin-lifecycle.spec.ts` covers en/fa/es/zh
  panel state, localized save/purge/legal-hold/archive/step-up flows and
  Persian axe serious/critical zero; existing admin-lifecycle/admin-console
  specs pass; build entry 250,987 B gzip / all JS 307,306 B within budgets.
  Docs ACCESSIBILITY/ARCHITECTURE/GUIDE/PERFORMANCE/CHANGELOG updated.
- External KMS and PKI admin panel localization (JT-058): translated
  `AdminKMSPanel` heading/description, refresh/loading/unconfigured states,
  provider/endpoint/masked-token/access-key/masked-secret/session-token
  summaries, localized last-sync/key-count and sync-error labels, AWS and
  Vault Transit form labels/aria/placeholders, clear-secret/session/Vault-token
  checkboxes, save/sync/delete actions, localized sync status/truncation,
  inventory heading/empty state/table headers and localized yes/no and
  multi-region markers; translated `AdminPKIPanel` heading/description,
  refresh/loading/unconfigured states, provider/username/masked-token/last-
  issue/last-serial/last-inventory summaries, provider-specific base-URL/token
  labels and placeholders, mount/role/namespace/Keyfactor username controls,
  clear-username/token checkboxes, save/sync/delete actions, localized
  sync/issuance statuses, CSR form labels/aria/issued serial/common-name/
  expiry labels, inventory heading/empty state/table headers and localized
  revoked/expired/valid statuses with 157 new keys across
  `en`/`fa`/`zh`/`es` plus typed union. Raised all-JS gzip budget
  310,000→320,000 B and all-dist gzip budget 320,000→340,000 B with rationale
  in `docs/PERFORMANCE.md` (entry JS unchanged at 255,000; build entry
  250,335 B gzip / all JS 303,211 B). Tests:
  `ui/tests/i18n-kms-pki.spec.ts` covers en/fa/es/zh panels, localized KMS
  inventory table, PKI inventory/CSR issuance and save/sync/issue/delete flows
  plus Persian axe serious/critical zero; existing KMS/PKI specs pass. Docs
  ACCESSIBILITY/ARCHITECTURE/GUIDE/PERFORMANCE/CHANGELOG updated.
- LDAP/Active Directory and SAML SSO admin panel localization (JT-058):
  translated `AdminLDAPPanel` heading/description, setup status and
  updated-by, loading state, bind-password masked/not-set, last-sync/sync-
  counts/sync-error summaries with localized counts, all form labels/aria/
  placeholders, enable/StartTLS controls, save/sync/delete actions and
  saved/synced/deleted/error messages; translated `AdminSAMLPanel` heading/
  description, setup status and updated-by, loading state, all form labels/
  aria/placeholders, enable checkbox, save/remove actions and saved/removed/
  error messages with 93 new keys across `en`/`fa`/`zh`/`es` plus typed
  union. Raised the all-dist raw budget from 1.4 MB to 1.5 MB with rationale
  in `docs/PERFORMANCE.md` for four-locale JSON catalogs (JS/CSS/gzip
  budgets unchanged; build entry 249,156 B gzip / all JS 297,271 B). Tests:
  `ui/tests/i18n-ldap-saml.spec.ts` covers en/fa/es/zh panels, localized
  LDAP sync counts and save/sync/delete flows plus Persian axe serious/
  critical zero; existing ldap-sync/saml-sso specs pass. Docs
  ACCESSIBILITY/ARCHITECTURE/GUIDE/PERFORMANCE/CHANGELOG updated.
- Admin Policy Git sync and CMDB inventory sync panel localization
  (JT-058): translated `AdminPolicyGitPanel` heading/description, refresh and
  loading states, unconfigured notice, last-sync/revision/proposal/token/
  commit-status write-back/last-write-back/error summary labels with masked
  token and enabled/disabled state, all form labels/aria/placeholders,
  clear-token and write-back checkboxes, save/sync/delete actions and
  saved/staged/deleted/error messages; translated `AdminCMDBPanel` heading/
  description, refresh/loading/unconfigured states, last-sync/counts/
  password-masked/error summary labels with localized counts, all form
  labels/aria/placeholders, field-mapping JSON validation error, clear-
  password checkbox, save/sync/delete actions and saved/sync-complete/
  deleted/error messages with 93 new keys across `en`/`fa`/`zh`/`es` plus
  typed union. Tests: `ui/tests/i18n-admin-integrations.spec.ts` covers
  en/fa/es/zh panels, localized save/sync/delete/error paths and Persian axe
  serious/critical zero; existing policy-git/cmdb-sync specs pass; build
  entry 248,523 B gzip / all JS 293,780 B within budgets. Docs
  ACCESSIBILITY/ARCHITECTURE/GUIDE/CHANGELOG updated.
- Tenant memberships and OIDC SSO panel localization (JT-058): translated
  `TenantMembershipsPanel` heading/description, admin-required notice, grant
  form labels/aria/button/loading state, memberships table aria/headers,
  loading/empty states, per-row role/revoke aria labels, revoke/revoking
  button and granted/updated/revoked/validation/failure status and error
  messages; translated `AdminOIDCPanel` heading/description, configured/not
  configured status and updated-by, loading state, form/checkbox/field labels
  and aria, client-secret configured suffix, save/remove buttons and
  saved/failed/removed error messages with 66 new keys across
  `en`/`fa`/`zh`/`es` plus typed union. Tests:
  `ui/tests/i18n-memberships-oidc.spec.ts` covers en/fa/es/zh controls, grant/
  revoke/save/remove status messages, localized non-admin notice and Persian
  axe serious/critical zero; existing tenant-memberships/admin-oidc specs
  pass; build entry 247,179 B gzip / all JS 288,694 B within budgets. Docs
  ACCESSIBILITY/ARCHITECTURE/GUIDE/CHANGELOG updated.
- Fleet Tenant Settings panel localization (JT-058): translated
  `TenantSettingsPanel` heading/description, updated-by, loading state,
  branding/support/quota/data-region labels and placeholders, consent
  checkboxes and help text, maintenance-window/change-ticket/legal-hold
  controls and reason field, save button, admin-required notice, saved status
  and unavailable/save-failed error messages with 33 new keys across
  `en`/`fa`/`zh`/`es` plus typed union. Raised the all-JS gzip budget from
  285,000 to 310,000 bytes (entry budget unchanged at 255,000) with rationale
  in `docs/PERFORMANCE.md` for four-locale catalogs across remaining panels;
  build entry 246.8 KB gzip / all JS 285.8 KB. Tests:
  `ui/tests/i18n-tenant-settings.spec.ts` covers en/fa/es/zh controls, save and
  localized failure status, non-admin notice and Persian axe serious/critical
  zero; existing tenant-settings spec passes. Docs
  ACCESSIBILITY/ARCHITECTURE/GUIDE/PERFORMANCE/CHANGELOG updated.
- macOS system crypto discovery collector (JT-051): added read-only
  `discovery/macos.rs` collecting `security find-certificate -a -p`
  certificates from the system keychain, system root trust store and default
  user keychain plus `sw_vers` metadata on macOS. X.509 certificates are parsed
  with `x509-parser` into `macos-x509-certificate` components with public-key
  and signature algorithm entries, OID classification (RSA/ECDSA/EdDSA/DSA and
  ML-DSA PQC OIDs), key-bit/weak-key and weak-signature-hash flags, quantum
  vulnerability cues and metadata-only evidence (command target + output
  SHA-256; private key blocks/secrets ignored and never emitted). `sw_vers`
  emits a metadata-only `macos-os-version` component without TLS group/PQ
  capability claims. Compiled on every target with a runtime macOS no-op
  guard; wired into the macOS discovery phase. Tests: 5 new Rust unit tests
  using the OCSP certificate fixture plus algorithm classification, garbage/
  private-key-block rejection, sw_vers parsing and metadata-only evidence
  assertions; full Rust suite 172 passed, clippy -D warnings and fmt clean.
  Docs README/ARCHITECTURE/GUIDE (experimental platform note)/CHANGELOG
  updated.
- Admin guided setup checklist and tenant data encryption key panel
  localization (JT-058): translated `AdminSetupPanel` title/description,
  ready/in-progress badge, refresh/loading states, localized checklist
  progress counts with tenant slot, list aria label, status labels
  (complete/attention/pending/optional), optional badge, localized step link
  aria and open-section action; translated `TenantDataKeyPanel` title/
  description, refresh/rotate/confirm/cancel actions and confirmation dialog
  body/aria, active-key/created/key-count labels with localized digits and
  dates, localized key table aria/headers/status values/loading/empty states,
  rotation success/previous-key-retained notice and load/rotation error
  messages with 38 new keys across `en`/`fa`/`zh`/`es` plus typed union
  (server-provided onboarding steps and key IDs remain API-defined). Tests:
  `ui/tests/i18n-admin-setup.spec.ts` covers en/fa/es/zh panel content,
  rotation confirmation/status path, localized counts and non-admin notice
  with Persian axe serious/critical zero; existing admin setup/tenant key
  specs pass; build entry 246.3 KB gzip / all JS 283.4 KB within budgets.
  Docs ACCESSIBILITY/ARCHITECTURE/GUIDE/CHANGELOG updated.
- Settings & Admin feature-flag, demo-data and security-health panel
  localization (JT-058): translated `AdminFeatureFlagsPanel`,
  `AdminDemoDataPanel` and `AdminSecurityHealthPanel` headings/descriptions,
  refresh/save/seed actions, loading/checking states, updated-by
  timestamps, seeded-sample/error status messages, health status badges,
  warnings/table captions/headers, rotation guide labels and check status
  labels with 40 new keys across `en`/`fa`/`zh`/`es` plus typed union
  (server-provided flag/check/guide content remains API-defined). Tests:
  `ui/tests/i18n-admin-panels.spec.ts` covers en/fa/es/zh panel chrome,
  statuses, localized seeded sample status and Persian axe serious/critical
  zero; existing admin feature-flag/demo/security specs pass; build entry
  245.8 KB gzip / all JS 280.7 KB within budgets. Docs
  ACCESSIBILITY/ARCHITECTURE/GUIDE/CHANGELOG updated.
- Fleet Command Agent Inventory localization (JT-058): translated
  `AgentFleetInventory` title/description, search/filter state/severity/date
  controls and options, bulk selection region/count/export/clear actions,
  table headers/row checkboxes and pagination buttons, mobile card labels
  and empty state, bulk export and detail-load status/error messages, agent
  detail dialog labels/aria, latest findings/empty state, scan history and
  connection history tables (localized counts/dates/risk labels) with 63 new
  keys across `en`/`fa`/`zh`/`es` plus typed union. Tests:
  `ui/tests/i18n-fleet-inventory.spec.ts` covers en/fa/es/zh inventory
  filters/table/bulk actions/detail drawer, localized counts and Persian axe
  serious/critical zero; build entry 245.2 KB gzip / all JS 278.1 KB within
  budgets. Docs ACCESSIBILITY/ARCHITECTURE/GUIDE/CHANGELOG updated.
- Findings remediation blueprint prose localization (JT-058): translated
  `getResolutionDetails` recommendations and step lists for PQC signature,
  RSA key-length, hybrid KEM, legacy hash, AES-256, cleartext/TLS, TLS 1.3
  and default fallback guidance with 31 new keys across `en`/`fa`/`zh`/`es`
  plus typed union (canonical code examples unchanged). Tests:
  `ui/tests/i18n-findings.spec.ts` now asserts localized English/Persian
  recommendation and steps for `JANUS-PQC-001` plus localized Chinese
  default-branch guidance; full Playwright 188 passed, 1 skipped; build
  entry 244.5 KB gzip / all JS 275.2 KB within updated budgets. Docs
  ACCESSIBILITY/ARCHITECTURE/GUIDE/CHANGELOG updated.
- Finding lifecycle timeline drawer localization (JT-058): translated
  `FindingTimeline` dialog/title/close aria, loading/empty/error states,
  event-type labels, status badges and actor prefix, assignment heading,
  username/due-date fields and save action, comments heading/count,
  empty state, comment composer and status messages with 32 new keys
  across `en`/`fa`/`zh`/`es` plus typed union (including `status.reopened`
  and localized comment counts). Tests: `ui/tests/i18n-timeline.spec.ts`
  covers en/fa/es/zh timeline drawer labels, events, assignment/comments,
  RTL and Persian axe serious/critical zero; build entry 244.2 KB gzip /
  all JS 270.9 KB within updated budgets. Docs
  ACCESSIBILITY/ARCHITECTURE/GUIDE/CHANGELOG updated.
- Overview agent configuration dialog localization (JT-058): translated
  `HomeAgentStatus` agent config dialog title/description/close aria, server
  and applied version metadata, localized version/warning/error/status
  messages, assessment policy/interval/scan roots/excluded directories/source
  extensions/size limits/TLS target labels, field help texts, titles and
  placeholders, all five discovery capability options and footer
  close/rollback/restore/apply buttons with 73 new keys across
  `en`/`fa`/`zh`/`es` plus typed union and locale-formatted config numbers;
  remediation-blueprint guidance prose remains English. Tests:
  `ui/tests/i18n-overview.spec.ts` now exercises the localized fa/es/zh
  configuration dialog labels, metadata/status, restore message and
  buttons; existing agent-fleet spec passes. JS performance budgets in
  `ui/performance-budget.json` were intentionally raised (entry 245→255 KB,
  all JS 265→285 KB gzip) for the lazy-loaded translation catalogs with the
  rationale recorded in `docs/PERFORMANCE.md`; current build is 243.9 KB
  entry / 269.6 KB all JS. Docs ACCESSIBILITY/ARCHITECTURE/GUIDE/PERFORMANCE/
  CHANGELOG updated.
- PII/log redaction corpus expansion (JT-055): expanded the agent
  diagnostic-bundle redactor (`redactDiagnosticText`) to also redact
  passphrase/credential/cookie/session/access/refresh-token key-value pairs,
  GitHub classic/PAT tokens, Slack tokens, AWS temporary (`ASIA`) keys, Janus
  `jn_` API tokens, JWT-shaped tokens and email addresses (retaining
  `<redacted>`, `<redacted-private-key>`, `<redacted-email>` markers and
  redaction counts). Expanded LLM DLP (`internal/llm/dlp.go`) with GitHub,
  Slack, Janus-token, JWT and AWS temporary-key rules, passphrase/credential/
  cookie/session key-value patterns and sensitive JSON keys (`passphrase`,
  `credential(s)`, `cookie`, `session_id`, access/refresh tokens). Added
  table-driven redaction corpus tests covering all new patterns plus benign
  context preservation and nested JSON key redaction; updated PRIVACY, GUIDE,
  DPA template and CHANGELOG.
- Overview agent-status and crypto-graph localization (JT-058): translated
  `HomeAgentStatus` visible status cards (heading/subtitle totals, view-all
  action, empty state, network/agent identity line, state/last-connection/
  last-scan/current-work labels, localized open-findings/files counters,
  rescan/details/configure buttons and rescan/report status messages) and
  `CryptoGraph` headings/description, agent-count caption, highlight button,
  graph/node aria labels, node-type labels and severity legend with 49 new
  keys across `en`/`fa`/`zh`/`es` plus typed union; agent configuration
  dialog prose remains English. Tests: `ui/tests/i18n-overview.spec.ts`
  covers en/fa/es/zh agent status/graph rendering, localized rescan
  completion and empty state, RTL and Persian axe serious/critical zero;
  existing agent-fleet/crypto-graph specs pass; entry JS 242.7 KB gzip
  (budget 245 KB) and all JS 262.7 KB (budget 265 KB). Docs
  ACCESSIBILITY/ARCHITECTURE/GUIDE/CHANGELOG updated.
- Organization tab localization (JT-058): translated `DepartmentsPanel`
  hierarchy heading/description, unassigned-assets summary, department form
  labels/aria/placeholders, create/update/cancel/save/validation messages,
  read-only role notice, department table headers, localized rollup counts and
  tooltips, edit/delete/loading/empty states and interpolated created/updated/
  deleted/error status messages with 48 new keys across `en`/`fa`/`zh`/`es`
  plus typed union (using `tf()` and locale-aware numbers). Tests:
  `ui/tests/i18n-org.spec.ts` verifies en/fa/es/zh Organization rendering,
  localized form/aria labels, rollup numbers, created-status interpolation,
  RTL and Persian axe serious/critical zero; existing departments spec passes;
  entry JS 241.8 KB gzip (budget 245 KB) and all JS 259.4 KB (budget 265 KB).
  Docs ACCESSIBILITY/ARCHITECTURE/GUIDE/CHANGELOG updated.
- Shared findings table and drawer localization (JT-058): translated
  `FindingsGrid` toolbar, confidence/SLA controls, CSV/CBOM/report actions,
  saved-views controls and localized saved/applied/deleted/restore messages,
  bulk triage actions/messages, table headers/status badges/row and history
  aria labels, usage/AI-verdict badges, pagination summary/controls, empty and
  error states, and finding-drawer provenance/confidence/section labels and
  action buttons with 116 new keys across `en`/`fa`/`zh`/`es` plus typed union
  (using `tf()` interpolation and locale-aware numbers); remediation-blueprint
  guidance prose remains English. Tests: `ui/tests/i18n-findings.spec.ts`
  covers en/fa/es/zh toolbar/table/saved-view/drawer rendering, localized
  saved-view status interpolation, RTL and Persian axe serious/critical zero;
  existing finding-lifecycle/saved-views/undo/server-pagination specs pass;
  entry JS 241.3 KB gzip (budget 245 KB) and all JS 257.3 KB (budget 265 KB).
  Docs ACCESSIBILITY/ARCHITECTURE/GUIDE/CHANGELOG updated.
- CBOM viewer localization (JT-058): translated the CBOM tab's asset
  inventory and component findings matrix headings, asset mode/date/remediation
  labels, search placeholder/aria label, sortable table headers, empty states,
  pagination summary and previous/next controls with 27 new keys across
  `en`/`fa`/`zh`/`es` plus typed union, using `tf()` interpolation and localized
  number formatting for counts/component totals. Tests:
  `ui/tests/i18n-cbom.spec.ts` verifies en/fa/es/zh CBOM rendering, search
  placeholder/aria, paginated counts, empty states, RTL and Persian axe
  serious/critical zero; existing component pagination/finding lifecycle specs
  pass; entry JS 239.5 KB gzip (budget 245 KB) and all JS 250.5 KB (budget
  265 KB). Docs ACCESSIBILITY/ARCHITECTURE/GUIDE/CHANGELOG updated.
- Compliance tab localization and lazy-loaded locale bundles (JT-058):
  added `tf(key, vars)` `{name}` interpolation helper to i18n and translated
  the Compliance matrix, compliance exceptions and finding-baselines panels
  with 84 new keys across `en`/`fa`/`zh`/`es` plus updated status labels,
  action buttons/aria labels, validation/status messages, table headers and
  empty states (English output preserved). Non-English locale catalogs (`fa`,
  `zh`, `es`) now load as separate Vite chunks on demand with English fallback
  during load, keeping the entry JS bundle under its 245 KB gzip budget
  (239.2 KB entry / 249.0 KB all JS). Tests: `ui/tests/i18n-compliance.spec.ts`
  covers en/fa/es/zh Compliance rendering, localized action aria labels,
  interpolated status messages, RTL and Persian axe serious/critical zero;
  existing i18n/accessibility/compliance/baseline Playwright specs pass; docs
  ACCESSIBILITY/ARCHITECTURE/GUIDE/PERFORMANCE/CHANGELOG updated.
- macOS pf firewall backend for crisis traffic blocking (JT-083): added
  `plan_macos_pf` rendering deterministic inbound/outbound `block drop ...
  quick` rules (`inet`/`inet6`, optional `proto tcp|udp`, source/destination
  CIDR with optional port) loaded via `pfctl -a com.apple/janus_crisis -f -`
  and flushed via `pfctl -a com.apple/janus_crisis -F rules`; wired into
  `plan_for_current_os` for macOS. Requires root, PF enabled and an evaluated
  anchor reference (default macOS `anchor "com.apple/*"` wildcard); docs note
  existing PF states may need `pfctl -k`. Added Rust unit test covering rule
  rendering, IPv4/IPv6, ports, directions and cleanup; Rust suite 167 passed,
  clippy -D warnings and fmt clean. Docs API_REFERENCE/CRISIS_RESPONSE/GUIDE/
  RUNBOOKS/CHANGELOG updated.
- High-contrast accessibility mode and color-independent severity cues
  (JT-058): added a persisted header **Contrast** toggle
  (`data-contrast="high"` on the document element) that honors
  `prefers-contrast: more` until an explicit preference is saved, with
  high-contrast light/dark CSS palettes, stronger focus outlines/borders,
  shadow removal and palette overrides for arbitrary component colors; new
  `header.contrast*` keys in all four locales. Severity badges now pair
  localized text with distinct shape icons (shield/triangle/diamond/circle/
  info) and expose `severity-badge` styling in high contrast. Tests:
  `ui/tests/high-contrast.spec.ts` covers toggle/persistence, system
  preference precedence, golden computed colors and axe serious/critical
  zero in light and dark high contrast; `ui/tests/i18n-visual.spec.ts`
  captures distinct en/fa/zh/es Overview screenshots as Playwright artifacts
  with localized-label, direction, PNG dimension and uniqueness assertions.
  Docs ACCESSIBILITY/ARCHITECTURE/GUIDE/CHANGELOG updated.
- Locale-aware date/number formatting and component localization (JT-058):
  added `ui/src/i18n/format.ts` and `useFormat()` with cached `Intl`
  formatters bound to the active locale (`en-US`, `fa-IR`, `zh-CN`, `es-ES`)
  for date/time/short date, relative time, numbers, percentages and currency;
  replaced browser-locale `toLocaleString`/`toLocaleDateString`/
  `toLocaleTimeString` calls and raw percent formatting across components,
  including Persian digits/calendar, while preserving English output.
  Localized header chrome and relative freshness, Overview
  metric/certificate-health/remediation labels, scan coverage/evidence
  freshness table and severity badges with new translations in all four
  locale files and the typed key union. Tests: `ui/tests/i18n-format.spec.ts`
  covers formatter output in all four locales, fallback handling, localized
  Overview numbers/dates/severity badges/coverage labels, RTL switching and
  axe serious/critical (zero); existing accessibility/i18n Playwright suites
  pass. Docs ACCESSIBILITY/ARCHITECTURE/GUIDE/CHANGELOG updated.
- Audit log keyset cursor pagination (JT-054): `GET /api/audit-logs` now
  accepts `limit` (1-500, default 100) and an opaque versioned `cursor` for
  append-sequence DESC ordering, returns filtered tenant `X-Total-Count` and
  `X-Next-Cursor` on full pages, and rejects invalid limit/cursor with `400`;
  new store `ListAuditLogsByTenantPage` computes count + `seq < cursor.seq`
  keyset pages with a non-serialized `Seq` field; audit-pack/feature-log legacy
  listing behavior preserved. Tests cover cursor helpers, multi-page walk,
  tenant isolation, default page, invalid limit/cursor/method matrix and live
  Postgres cursor/count assertions; OpenAPI/API_REFERENCE/GUIDE/CHANGELOG
  updated.
- Webhook and notification delivery cursor pagination (JT-054): `GET
  /api/webhooks/deliveries` and `GET /api/notifications/deliveries` now return
  deterministic `created_at DESC, delivery_id DESC` pages with opaque
  versioned `cursor` keyset pagination, real filtered `X-Total-Count`
  totals (instead of page length) and `X-Next-Cursor` on full pages;
  notification delivery `limit` validates 1-500 (default 50) and invalid
  limit/cursor returns `400`. Store list methods now take a shared
  `DeliveryCursor` and return filtered totals via count + keyset SQL
  (`(created_at, delivery_id) < (...)`), with webhook/notification filter
  support and tenant isolation preserved. Tests cover cursor helper
  encoding/validation, multi-page walks, tied timestamps/id ordering,
  route/status filters, tenant isolation, invalid cursor/limit matrices and
  live Postgres cursor/count queries; OpenAPI/API_REFERENCE/GUIDE/CHANGELOG
  updated.
- Outbound GitHub/GitLab PR comment and commit-status posting (JT-051):
  added operator/admin `POST /api/git/pr-comment` and `POST
  /api/git/commit-status` reusing the tenant's Policy Git integration
  credentials (provider/base_url/repository and encrypted token from
  `/api/admin/policy-git`, token decrypted only for upstream auth and
  never returned/audited). PR comments validate positive `change_id`,
  markdown body (<=60000 chars, no control chars), optional matching
  repository and dry-run target preview; commit statuses validate 7-64
  hex SHA, state `success|failure|pending|error` (GitLab failure/error
  mapped to failed), optional safe context defaulting to configured
  `status_context`/`janus/policy-sync`, and whitespace-normalized
  description <=140 chars. Responses return posted metadata/comment id/url
  or dry-run target; audits `GIT_PR_COMMENT`/`GIT_COMMIT_STATUS` without
  body or token; provider errors return `502`, missing config/token or
  validation `400`. Tests cover GitHub and GitLab comment/status payloads
  and APIs, auth headers, dry-run no-call, default context/description,
  audit redaction, validation matrix, unconfigured/missing-token/decrypt
  failures and provider error handling; OpenAPI/API_REFERENCE/GUIDE/
  CHANGELOG updated.
- TLS certificate inventory keyset cursor pagination (JT-054): `GET
  /api/certificates` now accepts an opaque `cursor` for the default
  soonest-expiry order (unknown expiry last, `cert_id` ascending tie-break),
  requiring `offset=0` and returning `X-Next-Cursor` on full pages while
  `X-Total-Count` remains the filtered total; filters (`state`, `host_uuid`,
  `q`) apply before cursor paging and decimal-offset requests keep working.
  Cursor payloads are versioned base64url JSON validated on decode (encoding,
  version, non-empty bounded cert_id), with malformed or cursor+offset
  requests rejected as `400`. Tests cover multi-page walk, filtered cursor
  paging, equal-expiry and null-expiry tie ordering, cursor helper validation
  and invalid query matrix; OpenAPI/API_REFERENCE/GUIDE/CHANGELOG updated.
- Git/PR diff crypto review import (JT-051): added operator/admin
  `POST /api/imports/git-diff` accepting unified diffs (max 4 MiB / 200
  changed files / 20000 added lines) with optional provider/repository/
  change_id/title metadata and tenant-safe `host_uuid` / deterministic
  `source` (`git-<hash>`) identity. Parses hunks and added lines only
  (comment prefixes and removed lines skipped), creates one `source-file`
  component per unique non-deleted changed file, and detects weak TLS
  protocols/ciphers (honoring negated tokens and CLI flags), disabled TLS
  verification (env/shell flags plus `InsecureSkipVerify: true`,
  `rejectUnauthorized: false`, `verify=False`, etc.), legacy crypto-policy,
  weak hash/cipher algorithm usage and ECB mode, undersized RSA key sizes
  and added private key material (raw line content never echoed). Emits
  deterministic `GIT-TLS-WEAK-PROTOCOL`, `GIT-TLS-WEAK-CIPHER`,
  `GIT-TLS-VERIFY-DISABLED`, `GIT-CRYPTO-POLICY-LEGACY` (severity 4,
  `enable-tls13-hybrid`), `GIT-WEAK-ALGORITHM`, `GIT-WEAK-KEY-SIZE`
  (severity 4, `pqc-certificate-migration`) and `GIT-PRIVATE-KEY-MATERIAL`
  (severity 4, `rotate-baked-keys`) findings, runs active policy
  assessment, inserts telemetry and audits `GIT_DIFF_IMPORT`; returns
  file/component/weak/finding counts, per-rule map, truncation flag and a
  PR-ready `comment_body` summary. Tests cover multi-file diff mapping,
  line references, comment/removed/deleted exclusions, sensitive content
  non-echo, validation/limits/role/tenant guards and simple import;
  OpenAPI/API_REFERENCE/GUIDE/ARCHITECTURE/CHANGELOG updated.
- Container image archive and layer scanning import (JT-051): added
  operator/admin `POST /api/imports/container-image` accepting Docker save
  (`manifest.json`) or OCI image layout (`oci-layout`/`index.json`) tar or
  gzip-compressed tar archives (max 64 MiB input; bounded images/layers/
  entries/archive/decompressed/tracked-file limits) with tenant-safe
  `host_uuid` or deterministic `source` (`img-<hash>`) identity. Parses
  image config metadata and layer tar/gzip blobs with overlay semantics
  (whiteouts, opaque directories, overwritten files), creates `container-image`
  components (`<os>/<arch>`) plus up to 200 crypto-relevant `container-package`
  components from dpkg/apk databases, and scans env/cmd/entrypoint/labels
  (sensitive keys skipped, values never echoed) and layer crypto configs for
  weak TLS protocols, weak ciphers (honoring `!`/`-` exclusions), disabled
  TLS verification, legacy crypto-policies and baked private key material in
  any layer (content never included). Emits deterministic
  `IMAGE-TLS-WEAK-PROTOCOL`, `IMAGE-TLS-WEAK-CIPHER`,
  `IMAGE-TLS-VERIFY-DISABLED`, `IMAGE-CRYPTO-POLICY-LEGACY` (severity 4,
  `enable-tls13-hybrid`) and `IMAGE-PRIVATE-KEY-MATERIAL` (severity 4,
  `container-image-secret-removal`) findings, runs active policy assessment,
  inserts telemetry and audits `CONTAINER_IMAGE_IMPORT`; returns
  format/archive_format/images/layers/packages/components/weak_settings/
  findings plus truncation flags. Tests cover Docker save archive mapping,
  overlay/whiteout suppression, OCI layout gzip outer/layer scanning, private
  key detection, sensitive env non-echo, validation/role/tenant limits and
  helpers; OpenAPI/API_REFERENCE/GUIDE/ARCHITECTURE/CHANGELOG updated.
- Cloud KMS/HSM key inventory discovery import (JT-051): added
  operator/admin `POST /api/imports/kms` accepting a JSON key inventory
  (`{provider?, keys:[...]}` or `Keys`/`items`; max 4 MiB / 1000 keys) with
  tenant-safe `host_uuid` / deterministic `source` (`kms-<hash>`) identity.
  Accepts normalized and provider-style records (AWS `KeySpec`/`KeyState`/
  `rotationEnabled`/`KeyMetadata`, Azure `kty`/`crv`/`key_size`, GCP
  `versionTemplate.algorithm`/`protectionLevel`/`rotationPeriod`, HSM and
  protection-level signals; duplicate refs deduped) and creates `kms-key` /
  `hsm-key` components with normalized algorithm metadata (RSA, ECDSA curves,
  EdDSA, X25519/X448, DSA, SM2, AES, HMAC, ML-DSA, ML-KEM, SLH-DSA, Falcon).
  Emits deterministic `KMS-QUANTUM-VULNERABLE-KEY`, `KMS-WEAK-KEY-SIZE`,
  `KMS-LEGACY-ALGORITHM`, `KMS-WEAK-SIGNATURE-HASH` (severity 4,
  `pqc-certificate-migration`) and `KMS-ROTATION-DISABLED` /
  `KMS-DELETION-PROTECTION-DISABLED` (severity 3, `kms-key-lifecycle`)
  findings for active keys, runs active policy assessment, inserts telemetry
  and audits `KMS_IMPORT`; returns format/provider/providers/keys/components/
  weak_settings/quantum_vulnerable/findings counts. Tests cover mixed-provider
  inventory mapping, classification matrix, alias/nested metadata handling,
  dedupe, inactive lifecycle skipping, validation matrix, role guard, tenant
  isolation and key cap; OpenAPI/API_REFERENCE/GUIDE/ARCHITECTURE/CHANGELOG
  updated.
- Crisis Response traffic-blocking UI (JT-083): plan view adds an Active
  traffic blocking (firewall) panel showing deterministic
  `traffic_policy_version`, containment/effective status, staged/effective
  badge and normalized CIDR/direction/protocol/port rule table, with an
  operator/admin editor to add, edit, remove, reset and save up to 64 rules;
  server validation errors (e.g. over-broad/link-local CIDR) display inline
  while keeping the draft; containment activate/revert and plan resolve/reopen
  refresh effective state; resolved plans show a reopen note instead of the
  editor. Tests: extended Playwright crisis-response spec for staged rules,
  inline 400 validation error, add/remove/save request payload, effective/staged
  transitions across containment activate/revert and resolved/reopen guards,
  plus axe; full Playwright suite 174 passed / 1 skipped, UI build green;
  CRISIS_RESPONSE/GUIDE/CHANGELOG updated.
- Crisis active traffic-blocking firewall enforcement (JT-083): crisis plans
  gain operator-defined traffic block rules via migration 138
  (`crisis_plans.traffic_blocks`) and `GET/PUT
  /api/crisis/plans/{plan_id}/traffic-blocks` (max 64 validated/canonicalized
  IPv4/IPv6 CIDR rules with optional direction inbound/outbound/both, protocol
  any/tcp/udp and port 0-65535; rejects over-broad, unspecified, loopback,
  link-local, multicast and IPv4-mapped IPv6 ranges; audit
  `CRISIS_TRAFFIC_BLOCKS_UPDATE`). Rules remain staged until the plan's
  containment policy is active and unresolved; active tenant rules are merged
  deterministically into `traffic_policy_version` (`crisis-traffic-<16 hex>`
  or `crisis-traffic-none`) + `traffic_blocks[]` on `GET /api/agent/config`.
  Agent validates/normalizes rules, preserves the active policy on invalid
  updates, and reconciles host firewall rules only when the effective version
  changes: Linux atomic `nft` table `inet janus_crisis` or Windows PowerShell
  firewall rules in the `JanusCryptoBOM Crisis Traffic Block` group, with a
  marker file next to the cache (restart skip, failure throttling) and cleanup
  after containment revert/resolve or rules cleared. Tests: Go validation
  matrix/version determinism, handler lifecycle/staging/merge/resolve/revert
  and agent-config push tests, live Postgres round-trip/active gating/tenant
  isolation, Rust normalization/plan rendering/reconcile state-machine tests
  (166 Rust tests passed, clippy -D warnings, fmt); OpenAPI/API_REFERENCE/
  GUIDE/CRISIS_RESPONSE/RUNBOOKS/CHANGELOG updated.
- CI workflow crypto discovery import (JT-051): added operator/admin
  `POST /api/imports/ci` accepting a single GitHub Actions workflow or GitLab
  CI pipeline YAML/JSON (max 1 MiB / 500 jobs) with tenant-safe `host_uuid` /
  deterministic `source` (`ci-<hash>`) identity. Creates workflow/global and
  per-job components and scans env/`with` maps and script lines (skipping
  sensitive keys and never echoing values) for disabled TLS verification
  (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `curl -k`/`--insecure`,
  `wget --no-check-certificate`, `git config http.sslVerify false`,
  `insecure: true` inputs), legacy `update-crypto-policies --set LEGACY`,
  weak TLS protocols (config values and CLI flags) and weak cipher tokens,
  emitting deterministic `CI-TLS-WEAK-PROTOCOL`, `CI-TLS-WEAK-CIPHER`,
  `CI-TLS-VERIFY-DISABLED` and `CI-CRYPTO-POLICY-LEGACY` findings (severity 4,
  `enable-tls13-hybrid`). Runs active policy assessment, inserts telemetry and
  audits `CI_IMPORT`; returns format/provider/jobs/components/weak_settings/
  findings counts. Tests cover GitHub Actions and GitLab CI mapping, unknown
  GitLab hidden-job skipping, sensitive value non-echo, rule/algorithm counts,
  tenant isolation, role guard, validation and job cap; OpenAPI/API_REFERENCE/
  GUIDE/ARCHITECTURE/CHANGELOG updated.
- SSH hybrid PQC signature hardening recipe (JT-048/JT-083): added
  `ssh.pqc_signature_hardening` v1 to the recipe catalog/matcher (10 recipes;
  service `ssh`) selecting for SSH PQC/signature findings and updating or
  inserting global `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`,
  `CASignatureAlgorithms` and `HostbasedAcceptedAlgorithms` with
  `ssh-mldsa44-ed25519,ssh-mldsa87-p384` prefixed ahead of Ed25519/ECDSA
  P-384/P-521/RSA-SHA2 fallbacks. Agent transform generalizes the SSH
  directive replacer, preserves comments/CRLF, inserts missing directives
  before the first `Match` block, refuses targeted directives inside `Match`
  blocks and remains idempotent; sshd validation rolls back unknown algorithms
  on older servers. Tests: Go catalog/match tests (PQC vs legacy SSH routing),
  Rust transform/validation tests (161 Rust tests passed, clippy -D warnings,
  fmt); docs/OpenAPI/CHANGELOG updated.
- Windows trust-store certificate rotation recipe (JT-048/JT-083): added
  catalog recipe `windows.trust_store_certificate` v1 (service
  `windows-trust-store`, `janus-recipe-v1`) for operator-initiated signed
  certificate import/rotation. Agent parses/validates recipe JSON or legacy
  raw PEM payloads, rejects private key material/multiple/malformed
  certificates and arbitrary stores, computes/verifies the SHA-1 thumbprint,
  imports into allowed Windows stores, optionally exports and removes a
  superseded `replace_thumbprint` after backup, validates presence/absence and
  post-migration TLS, and restores the old certificate on failure. Added pure
  cross-platform parsing/validation tests and updated recipe catalog counts
  (9 recipes); CRISIS_RESPONSE/GUIDE/API_REFERENCE/CHANGELOG updated.
- Terraform plan crypto discovery import (JT-051): added operator/admin
  `POST /api/imports/terraform` accepting Terraform plan JSON
  (`planned_values.root_module.resources` plus nested child modules, or a
  simplified top-level `resources` list; max 4 MiB / 1000 resources) with
  tenant-safe `host_uuid` / deterministic `source` (`tf-<hash>`) identity and
  optional hostname. Creates per-resource components and recursively scans
  `values` (skipping sensitive keys and never echoing values) for weak TLS
  protocols/legacy TLS policies, weak ciphers (RC4/3DES/DES/NULL/EXPORT/MD5/
  anon/CBC/SHA1), disabled TLS verification (`insecure`, `skip_tls_verify`,
  `verify=false`, etc.), and classical/undersized KMS/ACM/key-vault/TLS key
  resources (`key_spec`/`key_algorithm`/`algorithm`, `rsa_bits`, ECDSA curves).
  Emits deterministic `TF-TLS-WEAK-PROTOCOL`, `TF-TLS-WEAK-CIPHER`,
  `TF-LEGACY-TLS-POLICY`, `TF-TLS-VERIFY-DISABLED`, `TF-WEAK-KEY-SIZE` and
  `TF-QUANTUM-VULNERABLE-KEY` findings, runs active tenant policy assessment,
  inserts telemetry and audits `TERRAFORM_IMPORT`; returns resources/
  components/weak_settings/quantum_vulnerable/findings counts. Tests cover
  plan mapping, nested modules, algorithms, rule counts, secret non-echo,
  audit, validation/isolation/role guards, resource cap and helper parsing;
  OpenAPI/API_REFERENCE/GUIDE/ARCHITECTURE updated.
- UI locale switcher and RTL foundation (JT-058): header language selector
  for `en`/`fa`/`zh`/`es` with localStorage persistence and browser-locale
  detection fallback, `html[lang]` and `html[dir]` updates (`fa` renders RTL),
  and translated navigation/tab/shell keys across all four locales (including
  missing `nav.admin` translations and new crisis/cases/organization/agility/
  analytics/waves/LLM/language keys). Missing component-level keys fall back
  to English. Added Playwright `i18n-rtl.spec.ts` verifying translation, RTL,
  persistence across reload, zh/es switching, axe zero serious/critical
  violations; accessibility/GUIDE/ARCHITECTURE docs updated with contribution
  guidance and honest remaining coverage.
- SDK retry hardening: finding status `PUT` updates are treated as
  HTTP-idempotent for bounded retry purposes in the Go, Python and TypeScript
  SDKs, so transient 502/503/504 or connection-reset errors are retried safely
  instead of surfacing as status-0 transport failures (Python/TS/Go unit tests
  added; docs/SDKS retry rules updated).
- SOC case server-side pagination (JT-054/JT-053): `GET /api/cases` now
  supports `limit` (1-200, default 50) and `offset` (>=0) with filtered
  `X-Total-Count`, `X-Limit`, `X-Offset` and `X-Next-Offset` headers while
  preserving status/priority/queue/assignee/overdue/q filters, tenant and
  department scoping, and priority/due/recency ordering; invalid pagination
  values return `400`. Cases UI requests 25-row server pages, shows
  `Showing X–Y of Z`, Previous/Next controls and page indicator for table and
  Kanban views, and resets to page 1 when filters change. Tests cover handler
  pagination headers/slicing/filtered totals/validation, live Postgres
  `Limit`/`Offset` and `CountSOCCases` assertions, and Playwright
  `cases-server-pagination.spec.ts`; docs/OpenAPI updated.
- Agent quarantine runtime containment (JT-050/JT-083): active agent quarantine
  state/reason is now pushed to agents through `GET /api/agent/config`
  (`quarantined`/`quarantine_reason`) from `ActiveAgentQuarantine` and
  validated/applied by the agent. While quarantined, the daemon skips
  scheduled scans, cancels/ignores scan requests, blocks signed update and
  rollback actions and refuses active mutation commands with an explicit
  runtime-containment error, while continuing heartbeat/config polling so
  operators still see the agent and release takes effect promptly. Local
  `janus-agent.toml` supports `quarantined` for offline containment. Tests:
  server remote-config quarantine push/clear handler test, live Postgres
  active quarantine assertions on quarantine/release, Rust remote-quarantine
  validation/apply/clear and mutation rejection tests (159 Rust tests passed,
  clippy -D warnings, fmt); docs updated.
- Crisis portfolio aggregation (JT-083): added tenant-scoped
  `GET /api/crisis/portfolio` returning `janus-crisis-portfolio-v1` computed
  with SQL aggregates over crisis plans/actions: plan counts by status and
  severity, open plans, active containment, oldest open plan age, action
  counts by status/automation, open/blocked/verified actions, SLA-breached
  non-terminal actions (honoring `case_sla_policies` overrides), linked/open
  linked cases, and the top 100 open-plan business services with aggregated
  findings/assets/action/SLA counts (sorted by open actions, open findings,
  criticality and name, with `services_truncated`). Resolved plans are
  excluded from service exposure. Crisis Response UI renders portfolio
  summary cards and a top-services table refreshed with the plan list. Tests
  cover handler aggregation/RBAC/tenant isolation, live Postgres SQL
  aggregation including SLA breach and service rollup, and Playwright
  portfolio display; OpenAPI/API_REFERENCE/GUIDE/CRISIS_RESPONSE updated.
- CloudFormation template crypto discovery import (JT-051): added
  operator/admin `POST /api/imports/cloudformation` accepting single YAML/JSON
  CloudFormation templates (max 4 MiB / 1000 resources) with tenant-safe
  `host_uuid` / deterministic `source` (`cfn-<hash>`) identity handling.
  Creates per-resource synthetic components and recursively scans resource
  properties (skipping sensitive keys and `UserData`, never echoing values)
  for weak TLS protocol/security policy values (`TLSv1.0/1.1`, `SSLv2/v3`,
  `TLS_1_0/1_1`, CloudFront legacy minimum versions, ELB legacy policy IDs),
  opaque legacy ELB TLS policies, weak cipher tokens (`RC4`, `3DES`, `DES`,
  `NULL`, `EXPORT`, `MD5`, `anon`, `CBC`, `SHA1`), and classical/undersized
  KMS/ACM key specs (`RSA_1024`, RSA/ECC/Ed25519/SM2). Emits deterministic
  `CFN-TLS-WEAK-PROTOCOL`, `CFN-TLS-WEAK-CIPHER`, `CFN-LEGACY-TLS-POLICY`,
  `CFN-WEAK-KEY-SIZE` and `CFN-QUANTUM-VULNERABLE-KEY` findings, runs active
  tenant policy assessment, inserts telemetry and audits
  `CLOUDFORMATION_IMPORT`; returns resources/components/weak_settings/
  quantum_vulnerable/findings counts. Tests cover template mapping,
  algorithms, rule counts, secret non-echo, audit, JSON wrapper,
  validation/isolation/role guards, resource cap and helper token parsing;
  OpenAPI/API_REFERENCE/GUIDE/ARCHITECTURE updated.
- Crisis narrative audience variants and manual editing (JT-083): added
  `executive`/`technical`/`regulatory` audience selection to
  `POST /api/crisis/plans/{plan_id}/narrative` via JSON `{audience}` or
  `?audience=` (validated, 400/413 errors); evidence includes audience and the
  `crisis-narrative` prompt is updated to v1.1 with audience-aware framing,
  while deterministic fallback returns distinct audience-grounded narratives.
  Migration 137 adds narrative `audience`, `edited_by`/`edited_at`/`edit_count`
  and `crisis_narrative_revisions` snapshots. New `PUT
  /api/crisis/narratives/{narrative_id}` validates manual replacement content
  (required summary/risks/steps, length/item/control-char limits, unknown
  fields rejected, whitespace normalization and list dedupe, preserved
  citations/provenance/guardrails), stores a revision snapshot, resets review
  to `pending_review`, and audits `CRISIS_NARRATIVE_EDIT`; new `GET
  /api/crisis/narratives/{narrative_id}/revisions` lists edit snapshots newest
  first; revisions are included in DSAR export/purge. Crisis Response UI adds
  an audience selector, audience/edited metadata, inline edit form and
  revision history. Tests cover audience variants and validation, manual edit
  validation/permissions/revisions/review reset/audit, live Postgres
  create/edit/revision/cross-tenant/DSAR/purge, and Playwright generate/select
  audience/edit/revisions/re-approve flow; OpenAPI/API_REFERENCE/GUIDE/
  CRISIS_RESPONSE updated.
- Dockerfile container build-config crypto import (JT-051): added
  operator/admin `POST /api/imports/dockerfile` accepting raw Dockerfile text
  or JSON `{dockerfile}` (max 1 MiB / 1000 instructions) with tenant-safe
  `host_uuid` / deterministic `source` (`docker-<hash>`) identity handling.
  Parses line continuations, `FROM ... AS stage`, `ENV`/`ARG` key-values and
  `ENTRYPOINT`/`CMD` JSON/shell args into per-stage `container-image`
  components; detects weak TLS protocols/ciphers, disabled certificate
  verification and `update-crypto-policies --set LEGACY`, skips sensitive env
  keys without echoing values, runs active policy assessment and telemetry
  insert, audits `DOCKERFILE_IMPORT`, and returns stages/components/
  weak_settings/findings counts. Tests cover sample Dockerfile findings/secret
  redaction/audit, JSON wrapper, validation/isolation/role guards, dangling
  continuations, duplicate stages and instruction caps; OpenAPI/API_REFERENCE/
  GUIDE/ARCHITECTURE updated.
- OpenSSL config deterministic remediation recipe (JT-048/JT-083): added
  `openssl.config_hardening` v1 to the recipe catalog/matcher (service
  `openssl`; payload `section`/`min_protocol`/`cipher_string`/`ciphersuites`
  defaulting to `system_default_sect`, `TLSv1.2`, AEAD cipher string, TLS 1.3
  ciphersuites). Agent transform updates/appends target keys within the
  existing section, preserves comments/inline comments/other sections and
  CRLF/LF, rejects invalid params and line continuation on target keys, and is
  idempotent. Added `openssl` local config syntax validation and
  restart-required reload notice in mutation engine. Tests: Go catalog/matcher/
  manifest tests, Rust recipe transform and mutation dry-run/active/
  idempotent/precondition tests; docs updated.
- Java security properties deterministic remediation recipe (JT-048/JT-083):
  added `java.security_hardening` v1 to the recipe catalog/matcher (service
  `java-security`, extensionless `java.security` now allowed by both server
  `agentcfg` and agent path policy) updating/appending
  `jdk.tls.disabledAlgorithms` and `jdk.certpath.disabledAlgorithms` with
  hardened algorithm lists while preserving comments, indentation and CRLF/LF.
  Agent recipe transform validates parameter chars/lengths, rejects line
  continuation on target properties, applies local Java properties syntax
  validation, records restart-required reload notice, and keeps idempotent
  no-op/backup behavior. Tests: Go agentcfg paths + recipe catalog/matcher,
  recipe manifest count/fidelity, Rust recipe transform tests and mutation
  active/dry-run/idempotent/precondition tests; docs updated.
- Signed deterministic recipe catalog manifest (JT-083): added unauthenticated
  read-only `GET /api/crisis/recipes/manifest` returning
  `janus-recipe-catalog-v1` with `recipe_count`, canonical `catalog_json`
  (`schema_version` + recipes[]), `sha256`, `catalog_version`
  (`recipes-<sha256[:16]>`), hex HMAC-SHA256 `signature` using the server
  command signing key, `signature_algorithm`/`key_source`/`signed_at`; returns
  `503` when the signing key is unset and `405` for non-GET. Added
  `TestCrisisRecipeCatalogManifest` (unsigned 503, canonical JSON/hash/HMAC
  verification, recipe fidelity, determinism, tamper detection, method guard);
  OpenAPI/API_REFERENCE/GUIDE/CRISIS_RESPONSE updated.
- Crisis SLO and error-budget definitions (JT-083): `docs/SLO.md` now
  includes suggested SLOs/error-budget policies for crisis action SLA
  adherence, auto-remediation queue freshness, open-plan timeliness and
  containment hygiene using `janus_crisis_sla_breached_actions`,
  `janus_crisis_auto_actions_pending_command`,
  `janus_crisis_oldest_open_plan_age_seconds` and
  `janus_crisis_containment_active`; Grafana crisis dashboard adds the SLA
  breached series.
- Crisis SLA breach metric, alert and runbook (JT-083): store
  `CrisisResponseMetrics` now counts non-terminal actions past their priority
  SLA due time using P0-P3 defaults and tenant `case_sla_policies` overrides;
  `/metrics` emits `janus_crisis_sla_breached_actions{tenant}`. Added
  `JanusCrisisSLABreached` Prometheus alert and `Crisis action SLA breached`
  runbook; updated metrics handler/live Postgres tests and docs.
- Persisted crisis narrative snapshots with reviewer sign-off (JT-083):
  migration 136 adds tenant-scoped `crisis_narratives` (plan FK cascade, source,
  model, full report JSONB, review status/note/reviewer/time; DSAR export +
  purge). Narrative generation now stores each snapshot and returns
  `narrative_id`/`review_status: pending_review`; added
  `GET /api/crisis/plans/{plan_id}/narratives`,
  `GET /api/crisis/narratives/{narrative_id}` and
  `POST /api/crisis/narratives/{narrative_id}/review`
  (`approved`/`rejected`, note required on rejection, max 500 without control
  chars, audit `CRISIS_NARRATIVE_REVIEW`). Crisis Response UI adds review
  status badge, review note input, Approve/Reject controls and reviewer
  metadata. Tests cover handler list/get/review validation/tenant isolation/
  audit/persistence, live Postgres snapshot/review/DSAR/purge and Playwright
  review flow; OpenAPI/API_REFERENCE/GUIDE/CRISIS_RESPONSE updated.
- Live telemetry-driven crisis trigger evaluation (JT-083): gRPC
  `StreamTelemetry` now invokes a wired `EvaluateCrisisTriggersOnTelemetry`
  hook after storing each payload (detached goroutine tracked by the graceful
  drain WaitGroup, 30s timeout), evaluating all tenant trigger rules with a
  5-second per-tenant throttle so newly arrived matching findings can create
  plans/activate containment immediately; periodic trigger worker remains the
  fallback and per-tenant isolation is preserved. Added
  `EvaluateCrisisTriggersForTenant` and tests covering direct tenant
  evaluation, disabled/custom skip outcomes, live throttling, post-window
  re-evaluation and cross-tenant isolation.
- Bidirectional ITSM ticket status sync into crisis actions (JT-083): added
  store `SyncCrisisActionsFromCase` transactional propagation triggered by SOC
  case ticket sync (manual endpoint and background worker). Resolving a
  ticket/case marks linked open/in-progress/blocked crisis actions `done` with
  `verified_by: itsm:<provider>`, verification note/timestamp and auto-resolves
  plans whose actions are all done/dismissed; reopening a resolved case reopens
  done actions and resolved plans. Ticket sync responses add
  `crisis_actions_updated`/`crisis_plan_ids`/`crisis_auto_resolved_plans`/
  `crisis_reopened_plans`, audit `CRISIS_ACTION_ITSM_SYNC`, and log crisis-sync
  errors without failing case/ticket sync. Tests cover handler propagation
  (resolved/reopened/error isolation/audit) and live Postgres SQL round-trip;
  OpenAPI/API_REFERENCE/GUIDE/CRISIS_RESPONSE updated.
- Per-priority crisis action SLA timers (JT-083): plan/action responses now
  enrich each action with `sla_hours`, `sla_due_at` and `sla_breached` plus
  `progress.sla_breached`, using P0→critical 4h, P1→high 24h, P2→medium 72h,
  P3→low 168h defaults overridden by tenant `case_sla_policies` resolution
  hours. Due time is computed from plan creation; only non-done/non-dismissed
  actions count as breached. Enrichment covers plan create/load/status,
  action updates, containment, verification/worker responses and narrative
  evidence; Crisis Response UI shows the breached count and per-action
  due/breached badges. Tests cover defaults, aging/breach, tenant overrides,
  completed exclusion, action update and verify responses plus Playwright
  SLA display; OpenAPI/API_REFERENCE/GUIDE/CRISIS_RESPONSE updated.
- Canary wave verification correlation (JT-083): crisis plan verification
  now loads tenant wave plans and maps `canary_targets` onto action hosts,
  adding `canary_wave_plan_id`/`canary_decision`/`canary_risk` to verify
  results. Promoted completed canaries add positive evidence and notes;
  evaluated active canaries report `pending`; rolled-back/auto-rolled-back
  canary hosts block actions with risk detail and `last_error` even when the
  finding is closed or linked command succeeded, while cross-tenant wave plans
  are excluded. Tests cover promoted/rolled-back/pending/tenant isolation and
  command-success blocking; OpenAPI/API_REFERENCE/GUIDE/CRISIS_RESPONSE
  updated.
- PKI certificate bundle import (JT-051): added operator/admin
  `POST /api/imports/pki` accepting PEM bundles or JSON `{pem?, certificates?[]}`
  (max 4 MiB / 200 certificates) with the same tenant-safe `host_uuid`/`source`
  identity handling as other imports. Private key blocks are rejected and
  non-certificate PEM blocks are ignored; parsed X.509 certificates become
  synthetic certificate components with public-key/signature algorithm
  metadata, and deterministic findings cover weak key sizes (RSA <2048,
  ECDSA <256, DSA), quantum-vulnerable keys/signatures, MD5/SHA-1 signatures,
  expired/not-yet-valid/expiring-soon validity, and invalid bundled-issuer
  signatures. Findings run through the tenant policy profile and telemetry
  pipeline with `PKI_IMPORT` audit; tests generate real certificates covering
  all rules, JSON input, validation/isolation/role guards, private-key
  rejection, certificate cap and chain verification; OpenAPI/API_REFERENCE/
  GUIDE/ARCHITECTURE updated.
- Guarded advisory crisis narrative (JT-083): added versioned
  `crisis-narrative` LLM prompt (v1.0) to the prompt catalog/offline dry-run
  registry and `llm.Service.GenerateCrisisNarrative` with bounded DLP-sanitized
  evidence, `<untrusted_evidence>` quarantine/injection detection, token/rate
  budgets, strict JSON/length/citation-subset validation, output DLP and
  injection checks. New operator/admin `POST /api/crisis/plans/{plan_id}/narrative`
  builds a bounded plan snapshot with allowed citation IDs, honors feature
  flag/consent/data-residency gates, returns the validated LLM narrative or a
  deterministic fallback (`llm_disabled`/`llm_error`) with `advisory_only`,
  `human_review_required`, hashes/model/token/latency and guardrail metadata,
  and audits `CRISIS_NARRATIVE` without mutating plan state. Crisis Response UI
  adds **Generate narrative** and renders summary, risks, steps, citations and
  guardrails. Tests: LLM guardrail/validation matrix, handler fallback/consent/
  residency/LLM success-invalid-output/no-mutation suite, registry/dry-run
  updates and Playwright/axe narrative flow; OpenAPI/API_REFERENCE/GUIDE/
  CRISIS_RESPONSE updated.
- Automatic crisis containment trigger rules (JT-083): migration 135 adds
  tenant-scoped `crisis_trigger_rules` (included in DSAR export/purge) with
  built-in/custom scenario targeting, min severity/count thresholds, cooldown,
  optional auto-containment and last-triggered plan tracking. Operator/admin
  `/api/crisis/triggers` CRUD, tenant-scoped `/api/crisis/triggers/{id}`
  read/partial-update/delete and `/evaluate`; validation guards, duplicate-name
  409, audits `CRISIS_TRIGGER_SAVE`/`DELETE`/`FIRE`. Trigger evaluation creates
  a crisis plan from the current assessment, reuses the shared containment
  activation path when `auto_contain` is set, skips disabled/cooldown/active
  scenario plan/threshold-not-met cases and is evaluated by the background
  worker (`JANUS_CRISIS_TRIGGER_INTERVAL`, default 1m). Crisis Response UI adds
  a trigger rules section with create/edit/toggle/delete, custom scenarios,
  Evaluate now and outcome display. Tests cover handler validation/CRUD/guards/
  evaluate/containment/cooldown/worker, live Postgres CRUD/due filtering/
  isolation/DSAR/purge and Playwright UI/accessibility; OpenAPI/API_REFERENCE/
  GUIDE/CRISIS_RESPONSE updated.
- Pre-crisis tabletop drills with history and export (JT-083): migration 134
  adds tenant-scoped `crisis_drills` snapshots (included in DSAR export/purge).
  Operator/admin `POST /api/crisis/drills` runs the assessment for
  built-in/custom scenarios without creating plans/commands, sending
  notifications or changing policy, stores the report and returns
  `janus-crisis-drill-v1` with `run_by`, assessment data and readiness checks
  (`active_assets`, `affected_exposure`, `ownership`, `action_plan`,
  `automation_paths`, `active_policy`, `notification_routes`) plus
  `ready`/`status`/`score`/counts/`gaps`, auditing `CRISIS_DRILL_RUN`.
  `GET /api/crisis/drills` lists recent tenant summaries; `GET
  /api/crisis/drills/{id}` reads a stored report; `/export` downloads
  `crisis-drill-<id>.json` and audits `CRISIS_DRILL_EXPORT`. Crisis Response
  UI adds **Run tabletop drill**, readiness/gap display, recent-drill history
  with View/Export and Download JSON. Tests cover ready/gap checks, history,
  view/export, tenant isolation, validation/role guards, live Postgres
  round-trip/DSAR/purge and Playwright history/export flow;
  OpenAPI/API_REFERENCE/GUIDE/CRISIS_RESPONSE updated.
- Tenant-level API request quotas (JT-054): migration 133 adds
  `tenant_settings.api_rate_limit_per_minute` (0 = global per-IP limit only,
  0–100000). `PUT /api/tenant/settings` validates it, preserves it on partial
  updates, audits `api_rate_limit_per_minute`, and a new middleware guard
  enforces a per-tenant fixed one-minute window emitting
  `X-Tenant-RateLimit-Limit/Remaining/Reset` and `429` with `Retry-After` when
  exhausted (settings cached 15s, store errors fail open). Added Tenant
  Settings UI input, Playwright coverage, handler/guard tests and live
  Postgres round-trip assertions; OpenAPI/API_REFERENCE/GUIDE updated.
- Kubernetes manifest crypto import (JT-051): added `POST
  /api/imports/kubernetes` (operator/admin) parsing single/multi-document
  YAML/JSON manifests (including `List`, max 8 MiB / 1000 objects) into a
  tenant synthetic asset (`host_uuid` or deterministic `source` → `k8s-…`).
  Scans Ingress TLS annotations and `spec.tls[].secretName`, ConfigMap crypto
  config text (skipping sensitive keys), and workload container env/args for
  weak TLS protocol/cipher tokens, emits synthetic components and deterministic
  `K8S-TLS-WEAK-PROTOCOL` / `K8S-TLS-WEAK-CIPHER` findings (severity 4,
  `enable-tls13-hybrid`), runs tenant policy assessment, inserts telemetry and
  audits `KUBERNETES_IMPORT`; Kubernetes `Secret` data and unrelated resources
  are skipped. Added `kubernetes_import_test.go` covering mixed manifests,
  component/algorithm/finding mapping, secret non-ingestion, tenant identity
  guards, validation/role guards and token helpers; updated OpenAPI,
  API_REFERENCE, GUIDE, ARCHITECTURE, CHANGELOG.
- Crisis verify post-migration TLS handshake correlation (JT-083): added
  `policy.DeniedByPattern` (case-insensitive deny matching with safe-PQC
  exclusions, shared with containment assessment) and
  `crisisObservedTLSRisk` comparing agent-reported `observed_tls` protocol,
  cipher suite, named group and signature algorithm against the scenario's
  affected algorithms plus cleartext detection. Verification now blocks
  actions (even when the finding closed or command succeeded) with a `tls_risk`
  reason and `last_error`, exposes `observed_tls`/`tls_risk` on verify results,
  while safe TLS 1.3/PQC-hybrid handshakes clear the risk and preserve normal
  verified/in-progress outcomes. Added
  `TestCrisisVerifyTLSCorrelation` covering weak RSA/X25519 handshake, safe
  hybrid handshake, closed+weak blocking, cleartext and audit/plan counters;
  updated OpenAPI/API_REFERENCE/CRISIS_RESPONSE/CHANGELOG.
- Scheduled crisis plan verification worker (JT-083): extracted the crisis
  verification loop into shared `verifyCrisisPlan` (used by the existing
  `POST /api/crisis/plans/{id}/verify` endpoint and the new background
  worker) and added `ListCrisisPlansDueVerification` (open active/mitigating
  plans with a non-dismissed action whose verification is missing or older
  than the cutoff, oldest first, max 100 per pass). Added
  `VerifyDueCrisisPlans`, `RunCrisisVerifyWorker` and
  `JANUS_CRISIS_VERIFY_INTERVAL` (default 5m; <=0 disables), wired into server
  startup; scheduled verifications use actor `crisis-verifier` and audit
  `CRISIS_PLAN_VERIFY`. Added mock-store worker test
  (`TestCrisisVerifyScheduledWorker`) covering due verification, fresh skip,
  stale re-verification and auto-resolve, plus live Postgres due-plan lookup
  assertions in `TestCrisisPlansAndSuggestionsLive` (passed); updated
  CRISIS_RESPONSE/GUIDE/CHANGELOG.
- GitHub Action Janus CI Gate (JT-054): added composite action
  `actions/janus-ci-gate/action.yml` with `mode: scan` (wraps
  `scripts/janus-ci.sh` with `fail-on`, outputting SARIF/CBOM paths) and
  `mode: api` (stdlib `janus_ci_gate.py` checking `/api/health` ok,
  `/api/overview` `readiness_score` against `min-readiness`, and open findings
  at/above `severity` via `/api/findings?status=open&severity_gte=N`), step
  summary, JSON report and `findings-count`/`readiness-score`/`passed` outputs.
  Added 4-test unittest suite against a local HTTP server wired into
  `make test-sdks` and CI docs job (with action metadata YAML validation and
  script syntax check), README and GUIDE/SDKS/CHANGELOG updates.
- Terraform provider `janus/janus` (JT-054): added `terraform/provider`
  (`terraform-plugin-sdk/v2`) with provider configuration (url/token or
  username/password/TOTP login, api_prefix, timeout; redirect refusal and
  API error diagnostics), `janus_overview` data source, and `janus_plugin` and
  `janus_agent_group` resources with full create/read/update/delete, computed
  health/usage fields and import support. Added unit tests against a fake
  Janus HTTP server covering schema validation, base URL normalization,
  login/config, overview, plugin/group CRUD and error/redirect handling
  (wired into `make test-sdks` and the CI Linux server job), README and
  `examples/basic/main.tf`; SDKS/GUIDE/CHANGELOG updated.
- Ansible collection `janus.cryptobom` (JT-054): added
  `ansible/collections/ansible_collections/janus/cryptobom` with a
  stdlib-only `plugins/module_utils/janus_api.py` client (base URL
  normalization, bearer/login auth, typed API errors, redirect refusal,
  findings/cases/ETag/idempotency/fleet plugin/group operations and resource
  diff helpers) and four modules: `janus_overview` (with optional
  `fail_below_readiness` gate), `janus_finding_status`, idempotent
  `janus_plugin` and idempotent `janus_agent_group` (both `state: present/absent`
  and check mode), plus collection metadata/docs. Added a pure-stdlib unittest
  suite against a local HTTP server (6 tests) wired into `make test-sdks` and
  the CI docs job with module syntax checks (no Ansible installation required);
  SDKS/GUIDE/CHANGELOG updated.
- TypeScript SDK live contract smoke (JT-054): added
  `sdk/typescript/tests/smoke_live.mjs` exercising the real server middleware
  stack through the JS SDK (health/auth errors/login, pagination + async asset
  iterator, findings, viewer RBAC, idempotent case creation, ETag 304/412,
  migration enqueue dry-run/step-up, `/api/v1`) and Go test
  `TestTypeScriptSDKAgainstRealServerStack` which locates Node 18+ and skips
  only when unavailable. Updated SDKS/GUIDE/CHANGELOG.
- OAuth 2.0 client-credentials flow (JT-054): migration 132 adds
  `oauth_clients` (hashed client secret, role, optional permission-group
  binding, token TTL, revocation, last-used). Added admin
  `GET/POST/DELETE /api/admin/oauth-clients` (one-time `oc_…` client ID and
  `jcs_…` secret, case-insensitive tenant name uniqueness, group validation,
  audit `IAM_OAUTH_CLIENT_CREATE`/`IAM_OAUTH_CLIENT_REVOKE`) and public
  `POST /api/oauth2/token` supporting `client_credentials` via form, JSON or
  HTTP Basic auth, constant-time secret hash comparison, archived-tenant
  rejection, live permission-group/department resolution, optional group
  permission `scope` subset, short-lived scoped Bearer JWT with exact TTL and
  no-store headers, `OAUTH2_TOKEN_ISSUE` audit and OAuth error responses.
  Clients included in DSAR export (secret hash stripped) and purge. Added
  Go handler/flow/middleware tests (`TestOAuth2ClientCredentialsFlow`), live
  Postgres client/DSAR test (`TestOAuthClientsAndDSARLive`, passed), Admin
  Console OAuth2 clients create/list/revoke panel and Playwright
  admin-console coverage; OpenAPI/API_REFERENCE/GUIDE updated.
- Per-API-token rate quotas (JT-054): migration 131 adds
  `rate_limit_per_minute` (0 = global limit only) to `api_tokens`;
  `POST /api/admin/api-tokens` accepts `rate_limit_per_minute` (0–100000) and
  `PATCH /api/admin/api-tokens/{token_id}` updates an active token's quota
  (audit `IAM_API_TOKEN_QUOTA_UPDATE`, rotate preserves the quota). Token
  verification returns the token ID and quota; the auth middleware enforces a
  per-token fixed one-minute window, emitting `X-RateLimit-Limit`,
  `X-RateLimit-Remaining` and `X-RateLimit-Reset`, and returns `429` with
  `Retry-After` and a JSON error when exhausted while unlimited tokens and
  other tokens' buckets are unaffected. Admin Console adds a rate-limit input
  and table column. Added middleware quota tests, admin lifecycle/PATCH/rotate
  tests, live Postgres round-trip/update/cross-tenant/revoked tests (passed),
  Playwright admin-console coverage; OpenAPI/API_REFERENCE/GUIDE updated.
- Agentless SSH scan UI (JT-050): Fleet Command adds `AgentlessScanPanel` to
  manage tenant SSH credentials (create/edit/delete, blank secret preserves
  stored secret, passphrase clear), pinned-fingerprint targets, target-scoped
  schedules with interval, run-now scans and scan job listing with stored
  output/error detail. Playwright `agentless-scans.spec.ts` covers credential
  creation/update without echoing secrets, target and schedule payloads, scan
  enqueue, job output display and schedule deletion. GUIDE/CHANGELOG updated.
- Agentless SSH scan orchestration (JT-050): migration 130 adds
  `agentless_credentials`, `agentless_targets`, `agentless_schedules` and
  `agentless_scan_jobs`. Added tenant-scoped encrypted SSH credential vault
  (`/api/fleet/agentless/credentials`, password/private-key validation,
  tenant envelope encryption, secrets never returned), SSH targets with
  required pinned host key fingerprints and caller-tenant credentials
  (`/api/fleet/agentless/targets`), interval schedules
  (`/api/fleet/agentless/schedules`, 5–10080 minutes), run-now and job
  listing/detail (`/api/fleet/agentless/scans[/{id}]`), and a background
  worker (`JANUS_AGENTLESS_WORKER_INTERVAL`, default 5s) that enqueues jobs
  for due schedules and claims/executes queued jobs (`FOR UPDATE SKIP
  LOCKED`). The SSH executor (`golang.org/x/crypto/ssh`) verifies the pinned
  host key fingerprint with constant-time comparison, authenticates with
  the decrypted password or private key/passphrase and runs a fixed
  read-only inventory probe, capturing bounded 64 KiB output with sanitized
  single-line failure reasons. Added handler/worker tests
  (`TestAgentlessCredentialVaultAndTargetValidation`,
  `TestAgentlessScheduleScanOrchestrationAndWorker`), in-process SSH server
  tests for password/key auth, fingerprint mismatch, wrong password and
  output caps (`TestSSHAgentlessRunnerPasswordKeyAndFailures`,
  `TestCappedBufferTruncatesAndHandlesConcurrentWrites`), and a live
  Postgres integration test (`TestAgentlessScanOrchestrationLive`); DSAR
  export (secrets stripped) and tenant purge include the new tables;
  OpenAPI/API_REFERENCE/GUIDE/ARCHITECTURE updated.
- Automatic rollout-ring promotion gates (JT-050): added
  `promotion_min_coverage_percent` (0-100, default 0 = disabled) and
  `promotion_max_command_failure_percent` (0-100, default 100) to the tenant
  agent update policy (migration 129), validated/persisted/audited
  (`promotion_gate=min:...,max_failure:...|disabled`). When enabled,
  `GET /api/agent/upgrade` evaluates earlier rollout rings against tenant agent
  health snapshots (recommended-version coverage and 24h agent command failure
  rate); hosts in later rings are withheld until every earlier ring is ready,
  while ring 0 is never blocked by its own coverage. Host responses include
  `ring_index` and `promotion_gate` (per-ring members/upgraded/coverage,
  command totals/failures, ready/reason, blocked_ring) and the withholding note
  names the blocking ring. Added Agent Update Rollout UI inputs for both gate
  values, Go handler/state tests (`TestUpdateRingPromotionGate`), live Postgres
  round-trip assertions, Playwright coverage + docs/OpenAPI updates.
- Agent upgrade rollback command (JT-050): added `rollback-upgrade` to
  single-agent control commands (`POST /api/agents/{id}/commands`) and group
  bulk actions (`POST /api/fleet/groups/bulk`), with an Agent Groups **Rollback
  upgrade** button. The agent restores the `<exe>.prev` binary saved by the
  last signed update, renames the current binary aside, runs the `--version`
  health check and re-execs on Unix; a missing backup or failed health check
  leaves/restores the current binary and reports the failure. A successful
  rollback records `update_rollback_hold_version` in the agent cache so the
  automatic updater reports the rolled-back version as held (without
  downloading its artifact) until the server recommends a different version.
  Added `agent_meta` key/value storage in the offline SQLite cache, Go handler
  tests (`TestFleetGroupBulkOperationsAndRollback`,
  `TestAgentEnqueueRollbackCommand`), Rust tests (control verb parsing,
  rollback swap/no-backup/health-check-failure, held-version skip; suite 153
  passed), Playwright coverage and OpenAPI/docs updates.
- Remote signed agent plugin distribution (JT-050): enabled tenant plugin
  registry entries are rendered and HMAC-SHA256 signed with the server command
  signing key and pushed to matching tenant agents through `GET
  /api/agent/config` as `plugin_registry_version` + `plugins[]` (`manifest_toml`,
  `sha256`, `signature`). Agents verify SHA-256, HMAC-SHA256 and TOML/manifest
  name/resource limits with `command_signing_key` before atomically replacing
  `plugin_commands`, reject invalid/tampered updates while preserving the active
  set, cap the registry at 64 plugins with unique names, and revert to local
  `plugin_commands` when the remote version is empty. Added server
  (`TestAgentRemoteConfigPushesSignedPlugins`) and agent
  (`remote_plugins_verify_signature_and_revert_to_local`,
  `remote_plugins_reject_tampering_and_preserve_applied_set`) tests; Rust suite
  151 passed. Updated API_REFERENCE, GUIDE, PLUGIN_GUIDE, ARCHITECTURE and
  CHANGELOG.
- Official TypeScript/JavaScript API SDK (JT-054): added dependency-free ES
  module `sdk/typescript/janus_sdk.mjs` with typed declarations
  `janus_sdk.d.ts`. Supports JWT login (+ optional TOTP), MFA step-up,
  `jn_` API-token bearer auth, origin/`/api`/`/api/v1` base-URL normalization
  and `apiPrefix`, offset + keyset cursor pagination with non-advancing cursor
  guard, `Idempotency-Key` case creation, ETag/`If-Match`/`If-None-Match`
  optimistic concurrency (304/412), migration enqueue with `X-Janus-Step-Up`
  and `X-Janus-Approval-Status`, typed error hierarchy, bounded retries
  honoring `Retry-After` (429 all methods; 502/503/504/transport only on
  idempotent/GET/HEAD requests), redirect refusal via `redirect: "manual"`,
  timeout/max-response bounds and injectable `fetchImpl`/`sleep`. Added
  `sdk/typescript/tests/sdk.test.mjs` (`node:test`, 6 tests) wired into
  `make test-sdks` and the CI docs job, updated SDKS/GUIDE/API_REFERENCE/
  README/CHANGELOG. Remaining JT-054: TypeScript live cross-language smoke
  test, Terraform provider, Ansible collection, per-token rate quotas and
  OAuth2 client-credentials flow.
- Crisis-response alert rules and dashboard panels (JT-083): added
  `janus-crisis` Prometheus alert group
  (`JanusCrisisContainmentActive`, `JanusCrisisAutoActionsPending`,
  `JanusCrisisBlockedActions`, `JanusCrisisCriticalServices`,
  `JanusCrisisStaleOpenPlan`) with runbook entries in `docs/RUNBOOKS.md`, plus
  Grafana timeseries panels for crisis plans/actions by status and
  containment/pending auto actions/critical services/pending linked cases/oldest
  plan age. Verified alert-to-runbook parity, YAML/JSON parse and dashboard
  schema shape.
- Crisis-response Prometheus metrics (JT-083): store `CrisisResponseMetrics`
  aggregates per-tenant crisis plans by status, actions by status, active
  containment plans, open/in-progress/blocked auto actions without a queued
  command, critical business services affected by non-resolved plans,
  non-terminal crisis actions linked to SOC cases, and oldest active/mitigating
  plan age in seconds. `/metrics` exposes `janus_crisis_plans{tenant,status}`,
  `janus_crisis_actions{tenant,status}`,
  `janus_crisis_containment_active{tenant}`,
  `janus_crisis_auto_actions_pending_command{tenant}`,
  `janus_crisis_critical_business_services{tenant}`,
  `janus_crisis_pending_linked_cases{tenant}` and
  `janus_crisis_oldest_open_plan_age_seconds{tenant}`. Added handler metrics
  test, live Postgres aggregation test, and GUIDE/CRISIS_RESPONSE updates.
- Staged rollout rings UI editor (JT-050): Agent Update Rollout panel now
  loads, edits, reorders, adds and removes ordered rollout rings (name,
  percent, per-group target checkboxes with catch-all indication) and saves
  them with `rollout_rings`, preserving the existing flat target-group and
  policy controls. Added Playwright coverage for ring creation, save payload,
  reload values and ring removal; GUIDE/CHANGELOG updated.
- Plugin registry UI catalog (JT-050): Fleet Command adds a Plugin Registry
  panel listing tenant plugin versions with usage health/limits, create/edit/
  delete forms (name/version/description/command/args/timeout/memory/CPU/
  enabled), and signed manifest preview showing `manifest_toml`, SHA-256,
  HMAC-SHA256 signature, algorithm and key source. Added Playwright coverage
  for create, health badges, signed manifest preview, edit/disable, delete and
  conflict errors, plus GUIDE/CHANGELOG updates.
- Staged rollout rings for agent updates (JT-050): migration 128 adds
  `rollout_rings JSONB` to `agent_update_policies`. `GET/PUT
  /api/tenant/update-policy` accepts optional ordered `rollout_rings` (≤10;
  unique case-insensitive names ≤64 chars, target group IDs ≤50/deduped
  validated against caller-tenant groups, rollout percent 0–100, at most one
  catch-all empty-group ring allowed only last; omitted preserves rings).
  Eligibility selects the first matching ring (or final catch-all) and applies
  that ring's percent with a hash keyed by host/version/channel/ring name,
  taking precedence over flat `target_group_ids`/`rollout_percent`; hosts
  outside all rings are withheld. `/api/agent/upgrade` resolves host groups when
  rings are configured and returns `rollout_policy.rollout_rings` and
  `selected_ring`; audit records `rollout_rings=name:percent:groupcount,...`.
  Added handler validation/eligibility/upgrade-manifest tests and live Postgres
  ring round-trip/update/clear/tenant-isolation tests plus OpenAPI/API
  reference/GUIDE/CHANGELOG updates.
- Bulk upgrade trigger (JT-050): added agent control verb `upgrade`
  (`apply_control_command` sets an atomic update-request flag; daemon idle loop
  runs an immediate signed update check/apply when `auto_update` is enabled,
  otherwise logs a warning) and exposed it through group bulk operations
  (`POST /api/fleet/groups/bulk` action `upgrade`), single-agent command enqueue
  (`POST /api/agents/{id}/commands {"command":"upgrade"}`), and the Agent Groups
  panel **Bulk upgrade** action. Upgrade commands use the durable
  `janus-agent` control queue with per-agent progress and the existing
  signed-manifest/rollout-policy gates. Added Rust control-verb test, handler
  bulk operation test, Playwright coverage, and API/OpenAPI/GUIDE/CHANGELOG
  updates.
- Group-targeted agent update rollouts (JT-050): migration 127 adds
  `target_group_ids` to `agent_update_policies`. `GET/PUT
  /api/tenant/update-policy` accepts optional `target_group_ids` (≤50
  caller-tenant agent group IDs, trimmed/deduped, empty clears to all agents,
  omitted preserves existing selection; unknown/cross-tenant IDs `400`), audits
  `target_groups` in `AGENT_UPDATE_POLICY_UPDATE`, and stores the selection.
  `GET /api/agent/upgrade?host_uuid=` resolves the host's enabled matching
  groups and withholds artifacts/eligibility when targeted groups are set and
  the host is outside them (existing channel/pause/rollout-percent/maintenance
  gates still apply); `rollout_policy` includes `target_group_ids`. Agent
  Update Rollout panel adds target-group checkboxes and persists the selection.
  Added handler/eligibility and live Postgres tests plus OpenAPI/API
  reference/GUIDE/CHANGELOG updates.
- Tenant plugin registry with signed versioned manifests and usage health
  (JT-050): migration 126 adds `plugin_registry` (tenant-scoped name/version
  uniqueness, command/args, timeout/memory/CPU limits, enabled flag, created
  metadata; included in DSAR export and tenant purge). Added `GET/POST/DELETE
  /api/fleet/plugins` with validation/normalization, tenant-scoped update and
  delete, duplicate `409`, audit `PLUGIN_REGISTRY_SAVE`/`PLUGIN_REGISTRY_DELETE`
  and usage health derived from latest-scan `agent-plugin-output` components
  (`healthy`/`stale` >30d/`no_data`/`disabled`, `agents_reporting`,
  `last_reported_at`). Added `GET /api/fleet/plugins/{id}/manifest` returning
  deterministic agent-compatible `plugin.toml` fields plus SHA-256 and
  HMAC-SHA256 signature over the TOML bytes using the server command signing
  key (verifiable by agent `plugin.toml.sig` checks). Added handler and live
  Postgres tests, and OpenAPI/API_REFERENCE/GUIDE/ARCHITECTURE updates.
- Fleet health alerts, agent quarantine and redacted diagnostic bundles
  (JT-050): migration 125 adds `agent_quarantines` (active/released state,
  reason/actor/time); included in DSAR export and tenant purge.
  `GET /api/fleet/health` returns tenant-scoped agent snapshots with derived
  alerts (`agent_stalled` high, `agent_version_drift` medium against the server
  recommended version, `agent_command_failures` high for ≥3 failed or strict
  majority of ≥2 janus-agent commands in 24h, `agent_quarantined` medium for
  active quarantine or quarantined lifecycle) plus summary counts.
  `POST /api/agents/{id}/quarantine` and `/quarantine/release` toggle state with
  audit `AGENT_QUARANTINE`/`AGENT_QUARANTINE_RELEASE`; while quarantined,
  durable janus-agent commands and signed migration commands are not
  drained/claimed for delivery (kept queued until release).
  `GET /api/agents/{id}/diagnostics/bundle` (operator/admin) returns asset,
  quarantine state, effective scan config, 24h command counters and diagnostics
  logs redacted for bearer tokens, api_key/token/secret/password/authorization
  assignments, URL credentials, PEM private keys and sk- keys with a
  `diagnostics_redactions` count and `AGENT_DIAGNOSTICS_BUNDLE` audit. Fleet
  Command adds a Fleet Health & Quarantine panel with summary, alerts,
  quarantine/release and bundle download. Added handler/redaction tests, live
  Postgres command-blocking/quarantine/health tests, Playwright coverage, and
  OpenAPI/API_REFERENCE/GUIDE/ARCHITECTURE updates.
- Agent-group bulk operations with progress and rollback (JT-050): migration
  124 adds `agent_bulk_operations` and `agent_bulk_operation_items`. `POST
  /api/fleet/groups/bulk` applies `scan-now`/`scan-pause`/`scan-resume`/
  `scan-cancel` (queues durable per-agent janus-agent commands) or
  `assign-profile` (requires caller-tenant profile, updates direct profile
  mappings and records prior mappings) to every current group member in one
  transaction; `GET /api/fleet/bulk-operations[/{id}]` returns tenant-scoped
  operations with derived status/progress (`queued`/`in_progress`/`completed`/
  `partially_completed`/`failed`/`rolled_back`/`rollback_partial`) and item
  command states/output; `POST /api/fleet/bulk-operations/{id}/rollback`
  restores captured profile mappings when unchanged (else marks
  `rollback_failed` per item), refuses non-profile or already-rolled-back
  operations with `409`; audits `FLEET_BULK_OPERATION_CREATE` and
  `FLEET_BULK_OPERATION_ROLLBACK`; DSAR export and tenant purge include bulk
  operations/items. UI Agent Groups panel adds Bulk rescan, Apply profile to
  members, recent bulk operations progress and Rollback. Added handler tests,
  live Postgres progress/rollback/partial-failure/tenant-isolation test,
  Playwright coverage, and OpenAPI/API_REFERENCE/GUIDE/ARCHITECTURE updates.
- Fleet agent groups and configuration inheritance (JT-050): migration 123 adds
  tenant-scoped `agent_groups` with static host UUIDs, dynamic metadata
  selectors (tags, business services, criticalities, OS substring), priority,
  enabled flag and optional configuration profile. Added `GET/POST/DELETE
  /api/fleet/groups` (validation, normalization/dedupe, tenant isolation,
  case-insensitive unique names, `FLEET_GROUP_SAVE`/`FLEET_GROUP_DELETE` audit)
  and `GET /api/fleet/groups/members?id=` active-asset membership preview.
  Effective `GET /api/fleet/config?host_uuid=` now inherits tenant defaults →
  matching enabled groups (lower priority number wins, reverse application so
  higher-precedence overrides) → direct agent profile mapping, overrides only
  non-empty/non-zero profile fields and reports `profile_id`/`applied_groups`.
  Groups are included in DSAR export and tenant purge. Added handler tests,
  live Postgres inheritance/isolation/membership/FK tests, Fleet Command
  Agent Groups panel with membership preview, Playwright coverage, and
  OpenAPI/API_REFERENCE/GUIDE/ARCHITECTURE updates.
- Agent-side crisis containment runtime enforcement (JT-083): `GET
  /api/agent/config` now always includes the host tenant's active policy
  `policy_version` and normalized `denied_algorithms` list (independent of
  scan-config `configured` state; reverting the policy sends an empty list that
  clears local containment). Agents validate and apply it (≤64 patterns, ≤128
  chars, no control characters, dedupe; invalid updates preserve the active
  policy), allow local `denied_algorithms` config for offline use, emit
  `JANUS-CONTAIN-001`/`002` containment findings from `janus-agent check` and
  local reports via `assess_with_denied` (safe PQC tokens exempt), and the
  mutation engine refuses signed commands whose `target_kem`/`target_signature`
  matches denied patterns or whose unified-diff patch introduces denied
  algorithms in non-comment lines (pre-existing lines, `!`/`-` cipher
  exclusions, comments and safe PQC tokens allowed; deterministic signed
  recipes are target-checked only). Added server handler tenant-isolation tests,
  agent comms/policy/mutation tests (149 Rust tests passing), and
  CRISIS_RESPONSE/GUIDE/API reference/OpenAPI updates.
- Deterministic `apache.tls_ciphers` crisis remediation recipe (JT-048/JT-083):
  matches Apache cipher findings and replaces active `SSLCipherSuite` directives
  with an AEAD-only cipher list preserving indentation, line endings and
  trailing comments; the agent applies `janus-recipe-v1` payloads through the
  existing Apache validate/reload/rollback path with preconditions and idempotent
  no-ops. Recipe catalog now exposes 6 recipes via `GET /api/crisis/scenarios`;
  added server matcher tests, agent recipe tests, and CRISIS_RESPONSE/GUIDE/API
  reference updates.
- Crisis responder notifications and chat/SIEM/ITSM dispatch (JT-083):
  `POST /api/crisis/plans/{id}/notify` renders a structured `summary`,
  `containment` or `verification` alert (plan/scenario/algorithm details,
  service and action progress counts, containment state, top actions) and
  sends it through the tenant's notification routes with existing severity,
  dedup (`crisis-<plan_id>-<event>`), quiet-hours queueing and retry
  semantics. Supports route filtering (≤50, unknown/cross-tenant `404`),
  dedup override and dry-run preview without deliveries. Added
  `notify.DispatchDetailed` with per-route outcomes (`success`, `pending`,
  `retrying`, `failed`, `skipped` with disabled/severity/dedup/quiet reasons),
  response delivery counts, `CRISIS_PLAN_NOTIFY` audit, Crisis Response UI
  **Notify responders** button, handler and notify unit tests, Playwright
  coverage, and OpenAPI/API reference/GUIDE/CRISIS_RESPONSE updates.
- Crisis verification and auto-close loop (JT-083): migration 122 adds
  `verified_at`, `verified_by` and `verification_note` to `crisis_actions`.
  `POST /api/crisis/plans/{id}/verify` re-checks current tenant findings and
  linked migration commands: remediated/resolved/missing findings close actions
  as `done` (clearing errors and recording verifier/time/note with command
  state); done actions whose finding reappears are reopened; failed or
  rolling-back linked commands mark actions `blocked` with error detail;
  pending/applying/validating or succeeded-with-open-finding/dry-run commands
  mark `in_progress`; manual blocked/in-progress statuses are preserved,
  dismissed actions are terminal, and accepted_risk/false_positive findings do
  not auto-close. When all actions are done/dismissed the plan auto-resolves
  (`auto_resolved=true`), audited as `CRISIS_PLAN_VERIFY`; resolved plans
  return `409`. Added tenant-scoped `GetMigrationByCommandID` store lookup,
  `UpdateCrisisActionVerification`, Crisis Response UI **Verify progress**
  button + verification notes/verifier display, handler tests covering all
  outcomes and command states, live Postgres round-trip, Playwright coverage,
  and OpenAPI/API reference/GUIDE/CRISIS_RESPONSE updates.
- Crisis containment policy activation and revert (JT-083): migration 121 adds
  `containment_policy_version`, `previous_policy_version`,
  `containment_activated_at` and `containment_activated_by` to `crisis_plans`.
  `POST /api/crisis/plans/{id}/containment/activate` snapshots the active
  tenant policy version, saves and activates a tenant profile
  `crisis-<plan_id>` copying the active profile with `denied_algorithms` =
  scenario affected algorithms merged with existing deny patterns (revision
  `crisis_containment`), and records actor/time/versions on the plan (audit
  `CRISIS_CONTAINMENT_ACTIVATE`, `policy_switched` broadcast).
  `POST /api/crisis/plans/{id}/containment/revert` restores the previous
  policy and clears containment state (audit `CRISIS_CONTAINMENT_REVERT`),
  refusing when no containment is active, the previous profile is gone, or the
  active policy changed externally. Policy profiles gained
  `denied_algorithms`; assessment now emits critical `JANUS-CONTAIN-001`
  (component algorithm) and `JANUS-CONTAIN-002` (network TLS parameter)
  findings for denied values while excluding safe PQC patterns. Crisis
  Response UI shows containment state with Activate/Revert actions. Added
  policy containment tests, handler containment lifecycle tests, live
  Postgres containment round-trip, Playwright coverage and OpenAPI/API
  reference/GUIDE/CRISIS_RESPONSE updates.
- Deterministic remediation recipes for crisis response (JT-048/JT-083):
  migration 120 adds `recipe_id`, `recipe_version`, `recipe_title`,
  `recipe_summary` and `recipe_payload` to `crisis_actions`. The new
  `internal/recipes` catalog matches config findings without an LLM:
  `nginx.tls_protocols`, `nginx.tls_ciphers`, `apache.tls_protocols`,
  `ssh.sshd_crypto_hardening` (global KexAlgorithms/Ciphers/MACs/
  HostKeyAlgorithms/PubkeyAcceptedAlgorithms hardening with hybrid PQ KEX and
  Match-block safety) and `windows.schannel_disable_legacy` (Schannel registry
  DWORD policy payload). Matching actions classify as `auto` with recipe
  metadata/payload taking precedence over suggestions, and recipes are exposed
  in `GET /api/crisis/scenarios` (`recipes[]`). `POST
  /api/crisis/plans/{id}/execute` enqueues recipe actions as signed migration
  commands carrying the persisted payload (audit `CRISIS_RECIPE_ENQUEUE`),
  preserving dry-run default, step-up for active runs, approval policy,
  maintenance/blackout windows, change-ticket policy and separation rules.
  The agent detects `janus-recipe-v1` payloads instead of unified diffs and
  applies them through the existing backup/validate/reload/post-TLS/rollback
  path, failing preconditions before writing and returning idempotent success
  for already-compliant configs. The Crisis Response UI shows recipe
  id/title/version on action rows. Added unit and handler tests, live Postgres
  recipe field round-trip and Rust recipe/mutation tests; OpenAPI, API
  reference, GUIDE, ARCHITECTURE and `docs/CRISIS_RESPONSE.md` updated.
- Crypto crisis response action plans (JT-047): migration 119 adds
  `crisis_plans` and `crisis_actions`; `GET /api/crisis/scenarios` exposes
  built-in break scenarios (`qday_public_key`, `rsa_broken`, `sha1_broken`,
  `tls_downgrade`) with affected/safe patterns, replacement guidance and
  containment steps; `POST /api/crisis/assess` produces a read-only
  `janus-crisis-plan-v1` assessment with business-service rollups ranked by
  explainable P0-P3 priority (business criticality, finding severity,
  confidence) and actions classified `auto` (approved validated suggestion with
  agent-mutable patch target), `assisted` (agent-mutable config file awaiting a
  validated/reviewed suggestion) or `manual`, including recommended steps and
  excluded decommissioned/non-open findings. `POST/GET /api/crisis/plans`
  persist and list tenant plans (`CRISIS_PLAN_CREATE`),
  `GET/PUT /api/crisis/plans/{id}` read/update status (`CRISIS_PLAN_STATUS`),
  `PUT /api/crisis/plans/{id}/actions/{action_id}` tracks action status
  (`CRISIS_ACTION_STATUS`), `POST .../execute` enqueues `auto` actions through
  the existing signed-command suggestion-apply path with dry-run default,
  step-up for active runs and existing approval/window/change-ticket gates
  (`CRISIS_PLAN_EXECUTE`), and `POST .../cases` groups non-auto actions into
  per-service SOC cases with 50-finding chunks and P0-P3→case priority mapping
  (`CRISIS_PLAN_CASES_CREATE`). Adds tenant-scoped DSAR export/purge coverage,
  the **Crisis Response** UI tab (assessment form, containment checklist,
  service/action tables, plan lifecycle, dry-run/active execution with step-up,
  case materialization), `docs/CRISIS_RESPONSE.md` scenario/requirements/roadmap
  analysis, and OpenAPI/API reference/GUIDE updates. Includes pure engine and
  handler tests, live Postgres persistence/DSAR test and Playwright coverage
  with axe checks.
- Migration command status dashboard (JT-047): `GET /api/migrations/status`
  (any authenticated role, tenant-scoped, read-only) returns total/active/
  dry-run transaction counts, active command counts by state, delivery status
  and approval status, in-flight and stalled counts (commands in flight with
  `updated_at` older than 900s are flagged), up to 100 oldest-updated
  in-flight active commands with hostname/service/state/approval/requester/
  change ticket/age, and up to 20 newest active failures with `last_error`;
  dry-run transactions are counted only in `total`/`dry_run`. Adds the
  Migrations tab **Migration Command Status** panel with summary cards,
  state/delivery/approval count tables, in-flight/stalled command rows, recent
  failures and manual refresh. Includes store aggregation with a live Postgres
  test, HTTP handler tests, Playwright spec with axe checks, and OpenAPI,
  API reference and GUIDE updates.
- Bulk migration blast-radius preview (JT-047): `POST
  /api/migrations/blast-radius` (operator/admin, read-only, no audit/side
  effects) previews a scope of wave plans (max 50) and/or host UUIDs (max 500)
  with optional case-insensitive algorithm filter. Resolves selected wave
  `asset_ids` against tenant assets (missing IDs reported), rolls up open
  findings by severity/algorithm/host, in-flight non-dry-run migration
  commands (dry-run excluded), transitive dependent waves with
  `blocked_by`/`blocked`, active blackout/maintenance windows and policy gates
  (`required_approvals`, `enforce_maintenance_windows`,
  `require_change_ticket`), and produces a deterministic 0-100 `risk_score`,
  `risk_level` (`low`/`medium`/`high`/`critical`), documented `risk_factors`
  and `warnings`. Adds `waveplan.ComputeBlastRadius` with unit tests, HTTP
  handler validation/scope/policy/error tests, and a Migrations tab **Migration
  Blast Radius Preview** panel (wave checkboxes, host/algorithm inputs, risk
  badge/factors, summary cards, warnings, hosts, dependent waves and open
  migration tables) with a Playwright spec including axe checks. OpenAPI, API
  reference and GUIDE updated.
- ITSM change ticket linkage for migration commands (JT-047; migration 118 adds
  `migration_transactions.change_ticket` and tenant setting
  `require_change_ticket`, default false). `POST /api/migrations/enqueue` and
  LLM remediation `POST /api/llm/suggestions/{id}/apply` accept an optional
  `change_ticket` (trimmed; ≤128 chars, no control characters; `400` on
  malformed values). When `require_change_ticket` is enabled, active
  (`dry_run:false`) commands without a ticket return `409` with
  `code=migration_change_ticket_required`, settings lookup failures fail closed
  with `503` `code=migration_change_ticket_unavailable`, refusals audit
  `MIGRATION_CHANGE_TICKET_BLOCKED`, and dry-run is never gated (autonomous LLM
  active applies have no ticket and fail closed). The ticket is stored on the
  command, returned by `GET /api/migrations` and in approval views
  (`GET /api/migrations/approvals`, vote responses), and recorded in
  `ENQUEUE_MIGRATION`/`LLM_APPLY_REMEDIATION` audits as `change_ticket=...`.
  Tenant Settings adds a Require ITSM change ticket checkbox (partial PUT
  preserves it; audit `TENANT_SETTINGS_UPDATE` includes it); the Migration
  Console accepts an optional change ticket on enqueue and shows tickets in row
  details, and the approvals panel shows each command's change ticket.
  Migration Console rows also use a keyboard-accessible expand button with
  proper table semantics (axe clean). OpenAPI, API reference and GUIDE updated;
  tests cover ticket validation/policy/fail-closed/LLM/approval-view behavior,
  live Postgres persistence and Playwright UI flows with axe checks.
- Wave rollback campaigns and canary promotion/auto-rollback (JT-047; migration
  117 adds `rolled_back_at`, `rolled_back_by`, `rollback_reason`,
  `canary_decision` and `canary_evaluated_at` to `wave_plans`). Adds terminal
  `rolled_back` wave status and transitions `active|completed → rolled_back`;
  `PUT /api/waves/{id}` rejects direct `rolled_back` so rollback metadata and
  audit are always recorded. Adds `POST /api/waves/{id}/rollback` (operator/
  admin; optional reason ≤500 chars, no control chars; records actor,
  timestamp, reason and `canary_decision=manual_rollback`; audit
  `WAVE_PLAN_ROLLBACK`; dependent waves remain blocked). Adds `POST
  /api/waves/{id}/canary/evaluate` for active waves with canary targets:
  evaluates each target's latest non-dry-run migration state (missing, pending/
  in_progress, succeeded, failed or rolling_back) — any failure auto-rolls the
  wave back (`auto_rolled_back`, reason naming failed hosts, audit
  `WAVE_PLAN_CANARY_ROLLBACK`), all succeeded promotes to `completed`
  (`promoted`, audit `WAVE_PLAN_CANARY_PROMOTE`), otherwise returns `pending`
  and records `canary_evaluated_at` without changing status or auditing.
  Wave Plan UI shows rolled-back status/metadata and canary decisions and adds
  Evaluate canary and confirmed Roll back actions. OpenAPI, API reference,
  GUIDE and CHANGELOG updated; tests cover planner transitions/metadata/canary
  decisions, HTTP handlers/validation/audits/dependent blocking, live Postgres
  round-trip of the new columns and a Playwright spec with axe checks.
- Settings & Admin tenant data encryption key panel: shows the active tenant
  envelope key id/creation time, key count and key history table (key id,
  status active/retired, created, creator, retired time) from
  `GET /api/admin/tenant-key`, and a confirmation-gated Rotate action calling
  `POST /api/admin/tenant-key/rotate` that reports the new active key and the
  retained previous key; non-admins see a read-only notice and no table or
  rotate controls. Playwright `tenant-data-key.spec.ts` covers load, rotation
  confirmation, key history refresh, wrapped-key non-display, axe checks and
  the non-admin view.
- Field-level envelope encryption for tenant secrets (JT-055; migration 116
  adds `tenant_data_keys` with one active wrapped AES-256 DEK per tenant).
  Tenant secrets (LLM API keys, CMDB password, KMS secrets/tokens, PKI/Venafi/
  Keyfactor tokens, LDAP bind password, policy-Git token) now encrypt as
  `v2:<key_id>:<base64(nonce||ciphertext)>` under the tenant's active DEK with
  tenant+key_id bound as GCM additional data; DEKs are wrapped by the
  `JANUS_SECRET_ENCRYPTION_KEY` KEK and lazily created on first use with a
  per-tenant advisory lock so concurrent first writes converge on one key.
  Legacy `v1:` KEK-encrypted ciphertext still decrypts (compatibility
  fallback), and stores without data-key support fall back to legacy v1.
  Adds admin-only `GET /api/admin/tenant-key` (active key metadata and history
  without wrapped key material) and `POST /api/admin/tenant-key/rotate`
  (retires the previous DEK for decrypt-only while keeping it wrapped,
  activates a fresh DEK for new writes, audits `TENANT_DATA_KEY_ROTATE`);
  `tenant_data_keys` participates in DSAR export with `wrapped_key` stripped
  and in FK-safe tenant purge. OpenAPI, API reference and GUIDE updated. Tests
  cover envelope encrypt/decrypt, cross-tenant key isolation, tampering and
  malformed ciphertext, legacy v1 fallback and non-key-store fallback,
  rotation keeping old ciphertext readable, key-status redaction/audit, and a
  live Postgres create-or-get/rotation/concurrent-first-use/DSAR/purge test.
- Dashboard web performance budgets (JT-077): `ui/performance-budget.json`
  defines deterministic gzip/raw asset-size budgets (entry JS 245,000 bytes
  gzip, all JS 265,000, all CSS 20,000, all dist gzip 320,000, all dist raw
  1,400,000) and `scripts/check-web-budgets.py` measures `ui/dist` with
  `gzip.compress(level=9, mtime=0)`, prints a PASS/FAIL table (or `--json`),
  fails closed with exit 1 on budget violations and exit 2 on missing dist or
  invalid budget. Wired into `make web-budgets`, `make linux-gate` and the CI
  `Dashboard build` job; documented in `docs/PERFORMANCE.md` (linked from the
  README table) with current headroom and explicit limits (asset-size gate,
  not field LCP/INP measurement).
- Developer environment and repository hygiene doctor (JT-076):
  `scripts/dev-doctor.sh` (`make doctor`) checks required/optional toolchains,
  git identity and branch state, dirty/untracked hints, that internal planning
  docs and generated/binary artifacts are not tracked, tracked files over 5 MiB
  outside image/press directories (warning), Go formatting, and the
  docs/OpenAPI/runbook contract scripts; prints PASS/WARN/FAIL with remediation
  hints and exits non-zero on failures. `CONTRIBUTING.md` documents `make
  doctor`, the pre-commit hooks in `.pre-commit-config.yaml` and the ADR folder.
  Shellcheck clean and run locally against the repository.
- Air-gapped LLM endpoints and per-user USD cost budgets (JT-049; migration
  115 adds `tenant_llm_configs.max_cost_usd_per_user_per_day` and
  `air_gapped`). `max_cost_usd_per_user_per_day` (env
  `JANUS_LLM_MAX_COST_USD_PER_USER_PER_DAY`) enforces a per-creator daily USD
  cost limit in `llm.Service.enforceTokenBudgets` using split input/output
  token usage since UTC midnight, failing closed on missing prices or store
  errors and reporting separately from the tenant budget; jobs with no
  creator skip the per-user check. `air_gapped` (env
  `JANUS_LLM_AIR_GAPPED`) restricts provider calls to loopback, private and
  link-local addresses: config validation uses `netguard.ValidateLocalURL`
  (http/https, loopback/private/link-local literals, metadata hosts blocked)
  and the LLM service uses `netguard.NewLocalOnlyClient`, which resolves and
  pins only local/private/link-local addresses, ignores ambient proxies,
  fails closed if any resolved address is public, and blocks cross-host or
  public redirects; local endpoints may omit an API key when air-gapped (the
  environment-configured LLM also honors the flag). Exposed in
  `GET/PUT/DELETE /api/tenant/llm-config` (with audit fields
  `air_gapped`/`max_cost_usd_per_user_per_day`), the Fleet Command Tenant LLM
  Configuration panel (air-gapped checkbox and per-user daily cost input),
  OpenAPI, API reference, GUIDE settings and `janus-server.env.example`.
  Tests cover local URL policy, local-only client blocking of public literals,
  public DNS resolution and public redirects, air-gapped service mode without
  API key, per-user cost budget precedence/threshold/store-error/anonymous
  cases, handler validation/isolation/effective-config/audit behavior, live
  Postgres round-trip and Playwright save/restore coverage.
- Reproducible benchmark and accuracy harness (JT-079): `scripts/bench.sh`
  with `make bench` and `make accuracy`. Bench mode discovers Go packages with
  `Benchmark` functions (currently `internal/policy` `BenchmarkAssess`),
  runs them with `-benchmem`, builds the release agent, generates a temporary
  481-file corpus (120 Go RSA keygen files, 120 JS MD5 files, 120 TS
  localization-label files, 120 Go `*_test.go` RSA files, one modern
  TLS 1.3/hybrid config), runs `janus-agent check --format json` three times
  and reports median duration/files-per-second alongside JSON findings and
  coverage counts. Accuracy mode runs the language/detector benchmark and the
  adversarial policy-finding corpus with `--nocapture`, extracts their printed
  metrics, and writes `accuracy.md`/`summary.json` explicitly labeling them as
  curated corpora rather than field estimates. Both modes record
  `metadata.txt` (timestamp, commit/worktree state, source version, OS, CPU
  model/cores, memory, Go/Rust/Cargo/Node versions) and emit `report.md` or
  `accuracy.md` plus `summary.json` under `dist/benchmarks/`. `docs/BENCHMARKS.md`
  documents methodology, a reference single-machine run, reproduction steps
  and limits, and is linked from the README documentation table; shellcheck
  clean and verified by running both modes locally.
- Detection quality hardening and adversarial corpus (JT-029): test-file matches
  (`*_test.go`, `test_*.py`, `*.spec.*`, `__tests__/`, `tests/`, ...) remain in
  the CBOM as `test-only` inventory but no longer produce policy findings in
  `policy::assess`, aligning `janus-agent check`, daemon findings and benchmark
  semantics so test fixtures are not reported as actionable vulnerabilities
  (previously a legacy RSA keygen in `*_test.go` produced a Critical finding).
  Tightened the RSA source pattern so lowercase matches require a `.` or `::`
  module/call separator (`rsa.GenerateKey`, `rsa::RsaPrivateKey`,
  `rsa.generate_private_key`) and no longer fires on JSON/JS object keys
  (`rsa: "RSA-2048 migration"` in localization files) or snake_case identifiers
  (`rsa_public_label`). Adds a curated adversarial benchmark
  (`detection_adversarial_benchmark`) that runs the real `policy::assess` path
  over 20 cases spanning true positives, config directives, test paths,
  localization/identifier noise and docs/comments/modern-PQC/suppression, printing
  per-category precision/recall (8/8 positives found, 0 false positives) and
  failing CI on any regression; it measures end-to-end policy findings rather
  than component flags and is labeled as a curated corpus, not a field estimate.
  Adds `docs/adr/0004-ast-semantic-analysis-roadmap.md` describing the phased
  regex/structural → tree-sitter AST → bounded dataflow → compiler-aware
  remediation roadmap and guardrails, linked from the GUIDE capability table.
- `janus-agent check` structured reports and negative-evidence coverage
  (JT-029/JT-023 docs alignment): adds `--format text|json|sarif|cyclonedx`,
  `--output <path>` (creates parent directories) and `--fail-on
  any|info|low|medium|high|critical` to the offline CI gate. Default `text`
  keeps the legacy `Rule ID: ...` lines and `No vulnerable cryptography
  found. Check passed.` sentinel, adding a coverage summary line.
  `--format sarif` emits SARIF 2.1.0 via a shared `report::render_sarif`
  renderer (driver `informationUri` fixed to the project repository);
  `--format cyclonedx` writes the CycloneDX CBOM; `--format json`
  (`schema: janus-check-report-v1`) includes findings plus a `coverage`
  negative-evidence section: source files scanned/analyzed, unchanged cache
  skips, files with inventory components, files without crypto inventory,
  components with/without findings, clean component paths (sample capped at
  100 with truncation flag), test-only algorithm/component counts, languages,
  component types, evidence/network observation counts, findings by rule and
  severity, and a `negative_evidence` boolean. `ScanResult` now tracks
  `files_scanned` from the static scanner so clean scans report what was
  actually analyzed. Rewrote `scripts/janus-ci.sh` to parse `--fail-on`
  correctly, default to `janus-agent`, keep its gate status separate from
  expected non-zero `check` exits when findings exist, and emit SARIF,
  coverage JSON and CycloneDX artifacts. Docs updated in GUIDE and QUICKSTART
  (the previously documented `--format`/`--output` flags did not exist
  before this change), plus Rust unit tests for report builders, threshold
  mapping, coverage counts and clean-component sampling cap.
- SOC case bulk actions and Kanban board (JT-042): adds
  `POST /api/cases/bulk-update` (operator/admin, `case_ids` 1-100 deduped,
  optional `status`/`priority`/`queue`/`assignee` with empty `assignee`
  clearing it; at least one field required). The store method
  `BulkUpdateSOCCases` locks all rows `FOR UPDATE` in one transaction and
  fails atomically with `ErrSOCCaseNotFound`/`404` if any ID is unknown or
  cross-tenant, leaving every case unchanged; department-scoped sessions must
  have every requested case inside their department subtree (fail-closed
  `404`). Transitioning a case into `pending_approval` from another status
  clears prior approval voting/decision state, while non-status bulk edits on
  an already-pending case preserve existing votes. Success returns
  `{updated, case_ids, fields}`, audits `CASE_BULK_UPDATE` and broadcasts a
  tenant WS `case_bulk_updated` event; validation errors return `400`,
  oversized bodies `413`, and >100 IDs `422`. Cases tab adds a Table/Kanban
  view toggle: the Kanban board renders workflow-status columns with case
  cards (priority, queue, assignee, due/overdue, escalation, approval
  progress) and supports drag-and-drop plus an accessible per-card move
  selector (read-only for viewers); the Table view adds per-row and
  select-all checkboxes with a bulk action bar (status, priority, assignee,
  clear-assignee, apply, clear selection) that reports the updated count.
  Adds handler unit tests (method/role gates, all validation branches,
  atomic 404 rollback, dedupe, clear assignee, approval-vote preservation and
  reset, department scope, audit fields), live Postgres transaction/rollback/
  vote-reset/isolation tests, Playwright `case-bulk-kanban.spec.ts` covering
  bulk updates, select-all, Kanban moves by selector and drag-and-drop, and
  viewer read-only behavior, OpenAPI/API reference/GUIDE updates.
- Trend CSV and compliance HTML scheduled/async report formats (JT-044):
  adds `trends` and `compliance` to `reportScheduleFormats` and
  `validExportJobFormats` (no database migration needed; format columns have
  no CHECK constraint). `trends` renders 90-day caller-tenant
  `posture_snapshots` (`ListPostureSnapshots` window query, up to 1000 points,
  chronological ascending) as RFC 4180 CSV `janus-posture-trends.csv`
  (`text/csv; charset=utf-8`, 11 columns: captured_at, readiness_score,
  assets, components, findings, critical/high/medium/low findings,
  open_migrations, stalled_agents; header-only CSV when no snapshots exist;
  store lookup errors fail the job rather than delivering fake empty data).
  `compliance` renders the tenant-scoped HTML compliance report via
  `complianceReport` (`janus-compliance-report.html`,
  `text/html; charset=utf-8`) with active compliance exceptions applied to
  critical/high counts and findings tables, identical to
  `GET /api/report/compliance`. Both work for webhook delivery and email MIME
  attachments in scheduled reports (`POST`/`PUT`/`.../run`/background worker)
  and for `POST /api/exports` async jobs downloaded via
  `GET /api/exports/{id}/download` (cross-tenant 404, `no-store`, attachment
  filename). Scheduled reports UI format dropdown adds both options;
  OpenAPI enums/descriptions, API reference, GUIDE and screenshots
  Playwright spec (`report-trends-compliance.spec.ts`) updated/added.
  Handler unit tests (CSV structure, 90-day window, empty vs error paths,
  exception suppression, schedule validation, full async queue -> worker ->
  download lifecycle, cross-tenant 404, invalid format 400) and live Postgres
  persistence/state-machine/window/isolation tests added.
- Per-tenant and per-user HTTP in-flight concurrency quotas with wedged-stream
  fault-injection coverage (JT-027): new concurrency guard runs after auth
  inside global body limits (`JANUS_TENANT_MAX_INFLIGHT` default 256,
  `JANUS_USER_MAX_INFLIGHT` default 64, `0` disables, negative values clamp to
  0 in `config.FromEnv`; Helm values `server.tenantMaxInflight` /
  `server.userMaxInflight` and ConfigMap entries added). Over-limit requests
  fail fast without queueing with `429` `Retry-After: 1` and machine-readable
  `code:tenant_concurrency_limit` or `code:user_concurrency_limit`; `/api/ws`
  long-lived WebSocket upgrades are exempt. Check-and-increment is atomic under
  a single mutex (no over-admission under concurrent bursts), counts decrement
  via `defer` on normal return and panic unwind, and zeroed map keys are deleted
  so memory stays bounded to currently active tenants/users. Rejections surface
  in existing `janus_http_requests_total` 429 metrics and request logs. Tests
  cover per-user vs per-tenant limit precedence, cross-tenant username
  isolation, `/api/ws` and unauthenticated exemptions, panic release, 400-way
  concurrent invariant checks and a real TCP `io.Pipe` wedged-body fault
  injection test (partial stalled uploads, fast-fail 429 probes, EOF release,
  client reset recovery, zero leaked slots) all passing under `go test -race`.
- Official Go and Python API SDKs (JT-054): Go client package
  `server/pkg/janusclient` (standard library only) and single-file Python
  stdlib client `sdk/python/janus_sdk.py` (Python 3.9+, no dependencies).
  Both support JWT login with optional TOTP or `jn_` API-token bearer auth,
  `POST /api/auth/step-up` MFA step-up tokens, `/api` or `/api/v1` prefix
  configuration, offset and `X-Next-Cursor` keyset pagination with iterators
  and non-advancing-cursor loop protection, `Idempotency-Key` case creation,
  SOC case `ETag`/`If-Match`/`If-None-Match` (304 and 412 handling) and
  `X-Janus-Step-Up` / `X-Janus-Approval-Status` on migration enqueue. Typed
  errors preserve HTTP status and machine-readable `code` from both JSON and
  plain-text error bodies; bounded retries honor `Retry-After` and retry
  `502`/`503`/`504`/transport failures only on idempotent requests. Python
  also refuses HTTP redirects so bearer tokens are never forwarded to a
  redirect target. Adds Go unit tests + runnable `ExampleClient`, Python
  `unittest` suite (wired into CI docs job and `make test-sdks`), cross-language
  contract tests running both SDKs against the real `httpapi.New` middleware
  stack (`sdk_contract_test.go` + `smoke_live.py`), and `docs/SDKS.md` linked
  from README, API reference and GUIDE.
- Cross-version schema upgrade integration tests: `make test-postgres` and
  CI `postgres-integration` (`go test ./internal/store/...` with
  `JANUS_TEST_DATABASE_URL`) now create isolated temporary PostgreSQL
  databases (`CREATE DATABASE`), apply contiguous historical migrations up
  to schema v1, v68 and v104 inside transactions, seed pre-upgrade rows using
  historical columns only, upgrade via `EnsureSchema()` to the latest schema
  and verify `schema_version` completeness/idempotency, data preservation,
  new-column defaults (report delivery channel, tenant maintenance setting,
  SOC approval defaults, permission-group department scope), post-upgrade
  features and DSAR export/purge. Temporary databases are dropped with
  `WITH (FORCE)` during cleanup; roles lacking CREATEDB/superuser skip
  cleanly. Full live store suite also remains rerunnable across consecutive
  runs on the same database.
- Migration command m-of-n approval policies (migration 114): adds
  `migration_approval_policies` (`required_approvals` 1-10 per tenant),
  `migration_approvals` (distinct-approver votes) and
  `migration_transactions` `approval_status`/`approval_required`/
  `requested_by` columns. Policy is disabled by default (existing enqueue
  behavior unchanged). With a policy configured, non-dry-run commands from
  both manual enqueue and LLM remediation apply are held with
  `delivery_status='pending_approval'` and never delivered by
  `DrainMigrationCommands` (which also filters `approval_status NOT IN
  ('pending','rejected')` as defense-in-depth). Adds
  `GET/PUT/DELETE /api/migrations/approval-policy`, `GET
  /api/migrations/approvals?status=...` and admin-only `POST
  /api/migrations/approvals/{command_id}` with separation from requester and
  prior voters, atomic threshold release to `queued`/`approved` under row
  lock, immediate permanent rejection (`rejected`), fail-closed policy
  lookup (`503`) and full `MIGRATION_APPROVAL_POLICY_*` /
  `MIGRATION_APPROVE` / `MIGRATION_REJECT` audit trail. Policies and votes
  participate in DSAR export and FK-safe purge. Migrations tab adds a
  Migration m-of-n approvals panel (admin policy/votes, non-admin read-only).
  Handler and live Postgres drain/approval/DSAR tests plus Playwright
  `migration-approvals` coverage added.
- Migration maintenance and blackout window enforcement (migration 113):
  adds `kind` (`annotation` default, `blackout`, `maintenance`) to
  `mitigation_windows` and `enforce_maintenance_windows` (default false) to
  `tenant_settings` (partial settings PUT preserves it when omitted).
  Active blackout windows block all non-dry-run migration commands while
  active; when `enforce_maintenance_windows` is enabled, active migrations
  also require an active maintenance window. Gating applies to manual
  `POST /api/migrations/enqueue` (`dry_run:false`) and LLM remediation apply
  (`dry_run:false`, manual and autonomous), runs after step-up/role/tenant
  checks and before command signing, fails closed (`503`
  `code:migration_window_unavailable`) on lookup errors, returns `409` with
  machine-readable `code` on refusals, and audits `MIGRATION_WINDOW_BLOCKED`.
  Dry-run commands are never window-gated. Window API supports `kind`
  validation and `?kind=` list filter. UI adds window kind select/badges and a
  Tenant Settings maintenance-enforcement checkbox. Handler matrix/gate/LLM/
  fail-closed tests, live Postgres kind/settings/purge tests and Playwright
  `migration-maintenance-windows` specs added.
- Scheduled report PDF and email delivery plus trend mitigation overlays
  (migration 112): adds `pdf` format for scheduled reports and async export
  jobs (`POST /api/exports` `format: "pdf"`, `janus-posture-summary.pdf`),
  rendered with pure-Go `internal/reportpdf` (dependency-free PDF 1.4 A4
  executive posture summary with verified xref offsets, WinAnsi escaping and
  multi-page support). Adds `delivery_channel` (`webhook` default or `email`),
  `route_id` and `email_to` to `report_schedules`: email delivery validates an
  enabled tenant `email` notification route with `smtp_addr`/`smtp_from`,
  accepts up to 20 deduplicated `email_to` recipient overrides (defaulting to
  route target recipients) and sends an RFC 5322 `multipart/mixed` message
  with base64 text and report attachment (SMTP password/secret redaction in
  errors, CRLF-safe headers). Updates and toggle-enabled preserve delivery
  channel settings. `GET /api/analytics/trends` now includes overlapping
  `mitigation_windows` and the Analytics readiness SVG chart draws shaded
  window bands with tooltips and an accessible legend. Scheduled reports UI
  adds format `pdf` and webhook/email channel selector with conditional
  fields. PDF/reportpdf/notify MIME tests, handler/validation/SMTP-stub
  delivery/redaction/worker tests, live Postgres schedule migration 112 tests
  and Playwright `scheduled-reports-email` and
  `analytics-mitigation-overlay` specs added.
- API platform conventions (migration 111): optional `/api/v1/...` alias
  routes to canonical `/api/...` before auth/tenant/RBAC/idempotency
  middleware (returning `Link` canonical headers and
  `X-Janus-API-Version` on all API responses). Generic `Idempotency-Key`
  support for non-GET `/api/...` requests (excluding `/api/auth/` and
  `/api/ws`) stores hashed per-tenant keys/request fingerprints in
  `idempotency_keys` (24h TTL) and replays completed non-5xx responses with
  `Idempotent-Replay: true`; in-flight duplicates get `409` with
  `Retry-After`, mismatched fingerprints get `422`, invalid keys get `400`,
  and `5xx`/panic/stream responses release the reservation for retry. RBAC
  runs before replays, and keys are removed on tenant purge. SOC case JSON
  now includes `etag` plus `ETag` response headers, `If-None-Match` returns
  `304` on `GET /api/cases/{case_id}`, and `PUT`/`DELETE` support `If-Match`
  (`412` `precondition_failed` on mismatch). Cases tab sends
  `Idempotency-Key` on create and `If-Match` on edit/status/delete with
  list reload on `412`. `janus-server` CLI adds `version --json` and
  `gen-hmac-key --json` and now exits with status `2` and usage on unknown
  flags/subcommands instead of starting the server. Full-stack handler,
  live Postgres and Playwright tests cover the new conventions.
- Fixed a claim-limit bug in `ClaimDueCaseTicketLinks` where `WHERE link_id
  IN (SELECT ... LIMIT $n FOR UPDATE SKIP LOCKED)` could be planned as a
  re-scanned nested-loop semi-join, letting `SKIP LOCKED` skip rows locked by
  the same statement and claim more than `limit` links once table statistics
  changed. Replaced with a materialized `FOR UPDATE SKIP LOCKED` CTE joined
  via `UPDATE ... FROM due`. Also cleaned `tenant_settings` rows in
  `TestRetentionPurgeExpandedLive` cleanup so the live store suite is
  rerunnable on persistent databases (verified by two consecutive full
  live store runs).
- SOC case queue assignment rules (migration 110): adds
  `case_assignment_rules` (tenant+queue key with ordered assignees and an
  atomic round-robin cursor). Adds `GET /api/cases/assignment-rules` and
  `GET/PUT/DELETE /api/cases/assignment-rules/{queue}` (admin writes,
  validation/dedupe, `CASE_ASSIGNMENT_RULE_UPDATE`/`DELETE` audits). Creating a
  case without an assignee now picks the next round-robin assignee for its
  queue; `POST /api/cases/{case_id}/auto-assign` assigns on demand for open
  cases with scope checks and `CASE_AUTO_ASSIGN` audit. Rules participate in
  DSAR export/purge; department-scoped sessions cannot manage rule config.
  Cases tab adds a Case assignment rules panel with admin save/edit/delete,
  read-only viewer table and an Auto-assign action on unassigned open cases.
  Handler/live Postgres tests and Playwright `case-assignment-rules` coverage
  added.
- SCIM 2.0 custom permission groups: `GET /scim/v2/Groups` now lists fixed
  role groups plus tenant custom permission groups, `POST /scim/v2/Groups`
  creates a permission group (`displayName` -> name, optional Janus extension
  `urn:janus:params:scim:schemas:extension:janus:2.0:Group` with description,
  validated/sorted permissions and same-tenant departmentId, optional
  members), and `GET/PUT/PATCH/DELETE /scim/v2/Groups/{id}` manages custom
  group attributes and membership (`members` add/replace/remove,
  `displayName`, extension object or `...:permissions`/`description`/
  `departmentId`). Membership maps `local_users.permission_group_id`, rejects
  admin users, revokes affected sessions, and custom delete is blocked while
  assigned to users or active API tokens; fixed role groups keep existing
  behavior and reject deletion. Audits `SCIM_GROUP_CREATE`/`REPLACE`/`PATCH`/
  `DELETE`; OpenAPI/API reference/GUIDE updated; SCIM custom group lifecycle
  tests added.
- SCIM 2.0 bulk operations: `POST /scim/v2/Bulk` supports RFC 7644 bulk
  requests for `/Users` and `/Groups` (POST/PUT/PATCH/DELETE) with up to 100
  operations and a 1 MiB payload limit, advertised in `ServiceProviderConfig`.
  Operations run sequentially with per-operation `status`/`response` bodies,
  partial execution without rollback, optional `failOnErrors` stopping,
  `bulkId:<value>` references to successfully created resources in later
  paths/data, and a `SCIM_BULK` audit summary. SCIM bulk handler tests cover
  discovery/validation/role gates, workflow/bulkId substitution/failOnErrors,
  tenant isolation and audit entries; OpenAPI/API reference/GUIDE updated.
- Department-scoped SOC case RBAC: department-scoped permission groups may now
  include `cases:read` and `cases:write`. `GET /api/cases` filters to cases
  with at least one linked finding where every linked finding's asset
  department is in the scope subtree (stale scope returns an empty list);
  case create/update require at least one in-scope linked finding; case
  detail, approval, merge, evidence, tickets, comments and watchers enforce
  data scope with `404` outside scope. Case SLA/approval-policy configuration
  routes and `/api/case-evidence/{evidence_id}` deletion remain denied for
  department-scoped sessions. Updated permission-group guidance, API/OpenAPI
  docs, Playwright coverage, handler and live Postgres filtering/scope tests.
- Department-scoped findings RBAC: department-scoped permission groups may
  now include `findings:read` and `findings:write` in addition to inventory
  permissions. `GET /api/findings` resolves the department subtree and filters
  results to findings on assets with metadata in scope (stale/missing scope
  returns an empty list); finding item routes (`timeline`, `comments`,
  `assign`, `status`) verify the finding's asset department and return `404`
  outside scope. Bulk updates, saved views, baselines, overview, analytics,
  search and host findings routes remain fail-closed for department-scoped
  sessions. Updated permission-group/API/OpenAPI docs and Settings & Admin
  guidance; handler and live Postgres filtering/resolution tests added.
- SOC case discussion comments, @mentions and watchers (migration 109): adds
  `case_comments` (sanitized plain-text body plus JSONB mentions) and
  `case_watchers`. Adds `GET/POST /api/cases/{case_id}/comments` with unique
  `@username` mention extraction (max 20, email-like text ignored) and
  `GET/POST/DELETE /api/cases/{case_id}/watchers` (username defaults to the
  caller; operator/admin writes, audit `CASE_COMMENT_ADD`,
  `CASE_WATCH_ADD`/`CASE_WATCH_REMOVE`). New comments dispatch notifications
  through tenant notification routes to non-actor watchers (`CASE-WATCH`) and
  mentioned users (`CASE-MENTION`). Comments/watchers transfer and dedupe on
  case merge, participate in DSAR export/purge, and the Cases tab adds a
  Discussion panel with read-only viewer mode. Handler/notify/live Postgres
  tests and Playwright `case-discussion` coverage added.
- SOC case approval-chain policies (migration 108): adds
  `case_approval_policies` (tenant `required_approvals` 1-5, default 1) and
  `case_approvals` (one vote per distinct approver per case). Adds
  `GET/PUT/DELETE /api/cases/approval-policy` for reading, admin
  configuration/reset and `CASE_APPROVAL_POLICY_UPDATE`/`DELETE` audits.
  `POST /api/cases/{case_id}/approval` now records distinct-admin votes:
  approvals stay `pending_approval` with `approval_count`/`approval_required`
  progress until the policy threshold completes, rejection is immediate,
  duplicate voters and creator self-approval return `409`, and case responses
  include the `approvals` vote history. Re-entering `pending_approval` clears
  votes; policies and votes participate in DSAR export/purge. Cases tab adds
  an admin-configurable Case approval chain panel with read-only viewer mode,
  approval progress and vote summaries. Handler/live Postgres tests and
  Playwright `case-approval-policy` coverage added.
- SAML 2.0 Service Provider SSO (migration 107): adds `tenant_saml_configs`,
  `saml_auth_states` and `saml_identities`, using
  `russellhaering/goxmldsig` for XML signature validation. Admins configure
  `GET/PUT/DELETE /api/admin/saml-config` (IdP entity/SSO URL/certificate, SP
  entity/ACS URL, allowed domains, group/email/display attributes,
  admin/operator groups, default role)
  with `SAML_CONFIG_UPDATE`/`SAML_CONFIG_DELETE` audits. `GET
  /api/auth/saml/login?tenant=…` stores a single-use 10-minute state/request ID
  and redirects with deflated/base64 `SAMLRequest` + `RelayState`; `POST
  /api/auth/saml/acs` consumes the state, validates signed Response/Assertion
  XML signatures (issuer, destination, InResponseTo, status, timing, audience,
  recipient, NameID/attributes), enforces domain allowlists, JIT-provisions
  `!sso` users via `saml_identities`, maps group roles and issues a Janus JWT
  with login audit reasons. SAML config/identities participate in DSAR
  export/purge. Settings & Admin adds a SAML 2.0 single sign-on panel.
  Handler/samlsp/live Postgres tests and Playwright `saml-sso` coverage added.
- LDAP / Active Directory authentication and directory sync (migration 106):
  adds `tenant_ldap_configs` and `ldap_user_profiles`. Admins configure
  `GET/PUT/DELETE /api/admin/ldap-config` (`enabled`, `url` with `ldaps://` or
  localhost/StartTLS `ldap://`, `bind_dn`, encrypted/masked/preserved
  `bind_password`, `base_dn`, `user_filter` with `{username}`, attribute
  defaults, `default_role`, `group_role_mappings` by group DN/CN) with
  `LDAP_CONFIG_UPDATE`/`DELETE` audits. `POST /api/auth/ldap/login` authenticates
  via service-account search + user bind, JIT-provisions/updates LDAP-managed
  local accounts (`!ldap` hash, local-account collisions rejected), maps the
  highest group role, and issues a Janus JWT with login audit reasons.
  `POST /api/admin/ldap/sync` pages directory entries, creates/updates LDAP
  users/profiles, skips invalid usernames and local-account collisions, disables
  absent LDAP users with session revocation, records last-sync counts and audits
  `LDAP_SYNC`. LDAP configs/profiles participate in DSAR export (bind password
  stripped) and purge. Settings & Admin adds an LDAP / Active Directory panel.
  Handler/directory/live Postgres tests and Playwright `ldap-sync` coverage
  added; `github.com/go-ldap/ldap/v3` dependency added.
- Tenant SOC case SLA policies (migration 105): `case_sla_policies` stores
  per-priority `resolution_hours` (1-720) and
  `escalation_cooldown_minutes` (5-1440). `GET /api/cases/sla-policies` returns
  effective policies for low/medium/high/critical with defaults (0 hours =
  no automatic due date, 240-minute cooldown); `GET/PUT/DELETE
  /api/cases/sla-policies/{priority}` reads, upserts (admin; audit
  `CASE_SLA_POLICY_UPDATE`) or resets (admin; `CASE_SLA_POLICY_DELETE`).
  `POST /api/cases` without `due_at` applies the priority policy due time
  (`CASE_CREATE` audit includes `sla_policy=true`); the SLA escalation worker
  uses the per-priority cooldown with the existing 4-hour fallback. Policies
  participate in DSAR export/purge. The Cases tab adds a Case SLA policies
  table editable by admins and read-only for viewers. Handler/live Postgres
  tests and Playwright `case-sla-policies` coverage added.
- Department-scoped permission groups (migration 104): `permission_groups`
  gains an optional `department_id` FK (`ON DELETE RESTRICT`) to a same-tenant
  department. `GET/POST/PUT /api/admin/permission-groups` accepts/validates
  `department_id`; department-scoped groups may only grant `inventory:read` and
  `inventory:write`, and deleting a department referenced by a group returns
  `409`. JWTs carry a `dept` claim and scoped API tokens resolve the group's
  department live; `ScopeEnforce` restricts department-scoped sessions to
  asset/inventory paths and fails closed elsewhere. Asset list, component list,
  metadata list/get/put/delete/history, and registry export/import filter to the
  department subtree (`DepartmentIDs` SQL filters in `AssetsPaginated` and
  `ComponentsPaginated`; out-of-scope assets return `404`, moving metadata
  outside scope is rejected). Settings & Admin Permission groups adds a
  department scope selector/column. DSAR export includes the scope and purge
  removes permission groups before departments. Handler/store/live Postgres
  tests and Playwright coverage added.
- Keyfactor Command certificate inventory provider (migration 103):
  `tenant_pki_configs` allows `provider: keyfactor` and adds `username`;
  `GET/PUT/DELETE /api/admin/pki` accepts a Keyfactor base URL, optional
  Basic-auth username (preserved when blank, clearable with `clear_username`)
  and encrypted/masked/preserved/clearable token (Basic password when username
  is set, otherwise Bearer token). `POST /api/admin/pki/sync` lists
  `GET {base_url}/KeyfactorAPI/Certificates` (or `{base_url}/Certificates` when
  the base URL ends with `/KeyfactorAPI`) with paging/revoked/expired query
  parameters, `x-keyfactor-requested-with: APIClient` and Basic/Bearer
  authorization through the SSRF-safe client, maps serial
  (`SerialNumber`/`Thumbprint`/`Id` fallback), CN/DN/issuer (CA name
  fallback), validity timestamps and revoked state/`RevocationDate`,
  deduplicates by serial, atomically replaces the provider-scoped cache
  (failures preserve the last good inventory), records last-inventory metadata
  and audits `PKI_INVENTORY_SYNC`. Settings & Admin PKI panel adds Keyfactor
  provider selection, username/token fields and keyfactor sync status/table
  display; CSR issuance remains Vault-only. Handler/store/live Postgres tests
  and Playwright `pki-keyfactor` coverage added.
- Venafi TLS Protect Cloud certificate inventory provider (migration 102):
  `tenant_pki_configs` allows `provider: venafi`; `GET/PUT/DELETE
  /api/admin/pki` accepts Venafi base URL (optional, default
  `https://api.venafi.cloud`), encrypted/masked/preserved/clearable API key
  (`token_configured`), requires a token on create or provider switch, and
  rejects CSR issuance for non-Vault configurations. `POST
  /api/admin/pki/sync` lists `GET /outagedetection/v1/certificates?limit=N`
  with the `tppl-api-key` header through the SSRF-safe client, maps
  serial/CN/subject/issuer/validity/status (retired/revoked modification time)
  metadata, deduplicates by serial, atomically replaces the provider-scoped
  cache (failures preserve the last good inventory), records last-inventory
  metadata and audits `PKI_INVENTORY_SYNC`. Settings & Admin PKI panel adds
  provider selection, Venafi API key fields, provider-aware sync status and
  provider display in the certificate table; CSR issuance remains Vault-only.
  Handler/store/live Postgres tests and Playwright `pki-venafi` coverage added.
- Vault Transit KMS key inventory provider (migration 101): `tenant_kms_configs`
  adds `mount`/`namespace` and allows `provider: vault_transit`;
  `GET/PUT/DELETE /api/admin/kms` validates Vault base URL/mount/namespace/token,
  encrypts/masks/preserves/clears the Vault token (`token_configured`) and
  audits `KMS_CONFIG_UPDATE`/`DELETE` (switching providers requires new
  credentials). `POST /api/admin/kms/sync` lists Vault Transit keys
  (`/v1/{mount}/keys?list=true`) and reads each key
  (`/v1/{mount}/keys/{name}`) with token/namespace headers through the
  SSRF-safe client, maps key type, latest version, usage, manager/state/origin
  and earliest creation date into `tenant_kms_keys`, atomically replaces the
  tenant cache, records last-sync metadata and audits `KMS_INVENTORY_SYNC`;
  `GET /api/kms/keys` exposes `latest_version`. Settings & Admin KMS panel adds
  a provider selector and Vault Transit config fields/clear-token flow.
  Handler tests (validation/masking/preserve/clear/provider switch, list/read
  mapping, limit/truncation, upstream/parse/decrypt failures preserving
  inventory, tenant isolation), live Postgres schema/DSAR test and Playwright
  `kms-inventory` coverage added.
- AWS KMS key inventory connector (migration 100): `GET/PUT/DELETE
  /api/admin/kms` stores tenant-scoped AWS KMS read-only credentials (region,
  optional endpoint override, access key ID, encrypted secret access key and
  optional STS session token masked/preserved/clearable) and audits
  `KMS_CONFIG_UPDATE`/`DELETE`. `POST /api/admin/kms/sync` paginates `ListKeys`
  and calls `DescribeKey` per key through the SSRF-safe client with AWS
  Signature Version 4 signing, atomically replaces cached `tenant_kms_keys`
  metadata (failures preserve the last good inventory), records last-sync
  status/error/count/time and audits `KMS_INVENTORY_SYNC`. `GET /api/kms/keys`
  lists cached keys (`X-Total-Count`); secrets are stripped from DSAR exports
  and configs/keys are purged with the tenant. Settings & Admin adds an
  **External KMS key inventory (AWS KMS)** panel with config, sync, delete and
  key table. Handler/store/live Postgres tests and Playwright `kms-inventory`
  coverage added.
- ITSM ticket push-back and background sync: `POST
  /api/cases/{case_id}/tickets/{link_id}/push` pushes the current case status
  to linked Jira issues (transition lookup/POST by target status) or ServiceNow
  incidents (number→sys_id lookup and PATCH state), refreshing link status and
  auditing `CASE_TICKET_PUSH`. A background worker
  (`JANUS_CASE_TICKET_SYNC_INTERVAL`, default 5m, `0` disables) leases due links
  with `FOR UPDATE SKIP LOCKED` and runs the same status sync/case mapping.
  Cases tab ticket links add a Push action. Handler/live Postgres tests and
  Playwright `case-tickets` coverage extended.
- Policy Git commit-status write-back (migration 99): `POST
  /api/admin/policy-git` gains `write_back_status` and configurable
  `status_context` (default `janus/policy-sync`). After each sync, Janus
  resolves the branch head commit and posts a best-effort GitHub/GitLab commit
  status (`success`/`failure` with proposal/error description), returning a
  `writeback` object, recording `last_writeback_*` metadata on the config and
  auditing `POLICY_GIT_WRITEBACK`; write-back failures never fail the policy
  sync. Settings & Admin Policy Git panel exposes the toggle/context and last
  write-back metadata. Handler/store/live Postgres tests and Playwright
  `policy-git` coverage extended.
- Vault PKI certificate inventory sync (migration 98): `POST
  /api/admin/pki/sync` lists certificates from the tenant's Vault PKI mount
  (`/v1/{mount}/certs?list=true`, optional limit 1–500 default 200), fetches
  each serial's certificate/revocation data through the SSRF-safe client,
  parses subject/issuer/validity/revocation, and atomically replaces the cached
  tenant inventory without wiping the last good data on failure. `GET
  /api/pki/certificates` lists the cached inventory ordered by expiry; config
  records last-inventory status/error/count/time and audits
  `PKI_INVENTORY_SYNC`; inventory participates in DSAR export/purge. Settings &
  Admin PKI panel adds **Sync PKI inventory** and a certificate inventory
  table. Handler/store/live Postgres tests and `pki-vault` Playwright coverage
  extended.
- SOC case ITSM ticket links and status sync (migration 97): `case_ticket_links`
  links cases to Jira issues or ServiceNow incidents through existing tenant
  notification routes. `GET/POST /api/cases/{case_id}/tickets` list and
  create/link tickets (Jira `/rest/api/3/issue` or ServiceNow
  `/api/now/table/incident`; existing keys validated by fetching status),
  `DELETE /api/cases/{case_id}/tickets/{link_id}` unlinks, and `POST
  /api/cases/{case_id}/tickets/{link_id}/sync` fetches external status through
  the SSRF-safe client, records sync errors, audits
  `CASE_TICKET_CREATE`/`LINK`/`UNLINK`/`SYNC`, and maps resolved/closed tickets
  to resolved cases and reopened tickets to in_progress. Links transfer and
  deduplicate on case merge and participate in DSAR export/purge. The Cases tab
  adds a Tickets panel for route selection, create/link, status sync and unlink.
  Handler/store/live Postgres tests and Playwright `case-tickets` coverage added.
- HashiCorp Vault PKI signing connector (migration 96): admins configure a
  tenant-scoped Vault PKI source via `GET/PUT/DELETE /api/admin/pki`
  (`provider`, HTTPS/localhost-HTTP `base_url`, `mount`, `role`, optional
  `namespace`, encrypted `token` masked/preserved/`clear_token`) with last
  issue metadata and DSAR export/purge. Operators/admins submit a PEM CSR to
  `POST /api/certificates/issue`; Janus validates the CSR signature, calls
  Vault `/v1/{mount}/sign/{role}` through the SSRF-safe client, verifies the
  returned certificate parses and matches the CSR public key, audits
  `PKI_ISSUE`/`PKI_CONFIG_UPDATE`/`PKI_CONFIG_DELETE`, and returns the
  certificate, CA chain and serial. Settings & Admin adds a Vault PKI panel
  for config, CSR issuance and result display. Handler/store/live Postgres
  tests and Playwright `pki-vault` coverage added.
- CMDB inventory sync (migration 95): tenant-scoped ServiceNow CMDB or Device42
  connector configuration (`GET/PUT/DELETE /api/admin/cmdb`) with safe base
  URL/resource/query/field-mapping validation, encrypted Basic-auth password
  (masked, preserved when blank, `clear_password`), last-sync metadata and DSAR
  export/purge. `POST /api/admin/cmdb/sync` fetches up to 1,000 records through
  the SSRF-safe client, matches existing tenant assets by hostname or host UUID,
  applies mapped owner/business service/criticality/tags with metadata
  validation/history and tag merging, skips unchanged/unmatched/invalid records,
  audits `CMDB_SYNC`/`CMDB_ASSET_UPDATE`, and records last status/counts/errors.
  Settings & Admin adds a CMDB inventory sync panel. Handler/store/live
  Postgres tests and Playwright `cmdb-sync` coverage added.
- Signed policy bundles: `GET /api/policies/{version}/bundle` exports an
  Ed25519-signed JSON bundle (canonical payload with profile SHA-256 and
  deterministic `key_id` derived from the command-signing secret), and
  `GET /api/policy-signing-key` publishes the verification key. `POST
  /api/policies/import-bundle` verifies key id, digest, signature and caller
  tenant, then stages the profile as a pending maker-checker policy proposal
  (`import`/`update`, 50-pending cap) rather than applying it directly.
  Exports audit `POLICY_BUNDLE_EXPORT`, imports audit `POLICY_BUNDLE_IMPORT`;
  Policy Studio adds a **Signed bundle** export action. Handler tests, UI build
  and Playwright policy-studio coverage added.
- Git-backed policy sync (migration 94): tenant-scoped GitHub/GitLab policy
  source configuration (`GET/PUT/DELETE /api/admin/policy-git`) with safe
  repository/branch/path validation, configurable GitHub Enterprise/self-managed
  GitLab `base_url`, token encrypted at rest (masked, preserved when blank,
  `clear_token` to remove), last-sync metadata and DSAR export/purge. `POST
  /api/admin/policy-git/sync` fetches the policy profile through the SSRF-safe
  client (GitHub contents API base64/SHA or GitLab raw file/SHA-256), validates
  the version, and stages a pending maker-checker policy proposal for separate
  admin approval, auditing `POLICY_GIT_SYNC` and enforcing the 50-pending limit.
  Settings & Admin adds a Policy Git sync panel (config, sync, last-sync
  visibility, delete). Handler/store/live Postgres tests and Playwright
  `policy-git` coverage added.
- MFA step-up for privileged actions: `POST /api/auth/step-up` verifies the
  signed-in local user's password + TOTP code (requires MFA enabled, rate
  limited, lockout-counted, audits `STEP_UP_GRANTED`/`STEP_UP_FAILED`) and mints
  a short-lived `su_` token bound to username + tenant (separate derived signing
  key, TTL `JANUS_STEP_UP_TTL` default 5m clamped 1–15m). `X-Janus-Step-Up` is
  now required for tenant archive/restore, DSAR purge, break-glass mint/revoke,
  and active (`dry_run:false`) migration enqueue / remediation apply, returning
  `403` with `code:step_up_required` when missing/invalid/expired; dry-run
  operations and `disableAuth` deployments remain ungated. Settings & Admin adds
  an inline step-up form for archive/restore and break-glass flows. Handler
  tests, UI build and Playwright admin-console/admin-lifecycle/accessibility
  coverage added.
- API-token permission-group scoping (migration 93): `api_tokens` gains
  `permission_group_id` (FK `ON DELETE SET NULL`), `POST /api/admin/api-tokens`
  accepts `permission_group_id` (admin-role tokens and unknown/cross-tenant
  groups rejected), and token verification resolves group permissions live so
  permission changes apply immediately. Scoped API tokens run through the same
  resource/action enforcement as scoped user sessions, fail closed if their
  group disappears, preserve the binding across rotation, and active
  (non-revoked) tokens block permission-group deletion (`409`). Settings & Admin
  adds token permission-group selection/column; handler tests, live Postgres
  store/DSAR test, UI build and admin-console Playwright coverage added.
- Break-glass emergency accounts (migration 92): admins mint short-lived
  emergency admin accounts via `POST /api/admin/break-glass` (`reason` required,
  `ttl_minutes` 5-240 default 60) returning a generated username and one-time
  password (bcrypt-hashed, never logged); list accounts with computed
  `active`/`expired`/`revoked` status and revoke via `DELETE
  /api/admin/break-glass/{username}` (disables user, advances shared session
  revocation cutoff, audits `IAM_BREAK_GLASS_CREATE`/`REVOKE`). Expired/revoked
  accounts cannot log in, break-glass login audits `reason=break_glass`, and
  minted JWTs expire at the account `expires_at`. Included in DSAR export/purge;
  Settings & Admin adds create/list/revoke with one-time password display.
  Handler/store/live Postgres tests and admin-console Playwright coverage added.
- Custom permission groups for scoped RBAC (migration 91): admins manage
  tenant-scoped permission groups (`GET/POST /api/admin/permission-groups`,
  `GET/PUT/DELETE /api/admin/permission-groups/{group_id}`) from a validated
  `resource:read/write` catalog (`GET /api/admin/permissions`), assign one to a
  local user via `permission_group_id`, and get JWTs carrying `pgroup`/`perms`
  claims. Scoped sessions require the matching resource/action grant per request
  path, never satisfy admin-only routes, keep self-service auth endpoints, and
  have sessions revoked when assignments or group permissions change. Group
  updates/deletes audit `IAM_PERMISSION_GROUP_*`, assigned groups cannot be
  deleted (`409`), groups are included in DSAR export/purge, and Settings & Admin
  adds permission-group CRUD plus user assignment. Handler/store/live Postgres
  tests and admin-console Playwright coverage added.
- Microsoft Sentinel and QRadar notification channels: `sentinel` routes POST a
  Log Analytics Data Collector JSON record array with SharedKey HMAC-SHA256
  authorization (`workspace_id` + masked base64 `shared_key`, optional
  `log_type`, default `JanusFindings`); `qradar` routes POST a severity-scaled
  offense to `<target>/api/siem/offenses` using the masked `sec_token` `SEC`
  header. Both channels validate URLs/configs, mask target/secrets on reads,
  preserve masked secrets on updates, and add Notification Routes UI fields.
  Notify/handler tests and Playwright `notification-siem` coverage added.
- Elastic notification channel: `elastic` routes POST an ECS-style alert document
  (`@timestamp`, `event.*`, `rule`, `host`, `message`, `janus` metadata) to a
  validated target URL, with optional masked `api_key` (`Authorization: ApiKey
  <key>`) and optional `dataset` (default `janus.finding`). Validation rejects
  unsupported keys/long datasets; masked secrets are preserved on updates and
  masked on reads. Notification Routes UI adds the Elastic channel fields;
  notify/handler tests and Playwright `notification-elastic` coverage added.
- SOC case evidence notes/links (migration 90): `GET/POST
  /api/cases/{case_id}/evidence` and `DELETE /api/case-evidence/{evidence_id}`
  store sanitized plain-text notes (1-4000 chars, control chars rejected) or
  validated http/https links (<=2048 chars) with optional labels, audit
  `CASE_EVIDENCE_ADD`/`DELETE`, enforce operator/admin writes and tenant
  isolation, transfer evidence to the target on case merge and include it in
  DSAR export/purge. Cases tab adds an Evidence panel (list/add/delete, viewer
  read-only) rendering content as escaped text. Handler/store/live Postgres
  tests and Playwright cases spec cover the flow.
- API token rotation: `POST /api/admin/api-tokens/{token_id}/rotate` replaces
  an active non-expired caller-tenant token's SHA-256 hash and display prefix
  in place, preserving name/role/tenant/expiry, returns the new plaintext once,
  immediately invalidates the old token, audits `IAM_API_TOKEN_ROTATE` and
  returns `404` for revoked/expired/cross-tenant tokens. Admin Console adds a
  Rotate button for active tokens. Handler/store/live Postgres tests and
  admin-console Playwright coverage added.
- Jira and ServiceNow ITSM notification channels: tenant notification
  routes accept `jira` (validated base URL, required `email`/masked
  `api_token`/`project_key`, optional `issue_type`; POSTs `/rest/api/3/issue`
  with Basic auth and summary/description/labels) and `servicenow` (instance
  URL, required `username`/masked `password`, optional `urgency` 1-3/category;
  POSTs `/api/now/table/incident`). Targets/secrets are masked on reads and
  preserved when echoed masked on updates; Notification Routes UI exposes
  both channels. Notify/handler tests and Playwright
  `notification-itsm.spec.ts` cover payloads/auth/validation/masking and UI.
- Splunk HEC notification channel: tenant notification routes accept
  `splunk_hec` (validated HTTPS/localhost HTTP HEC URL, required masked
  `token` config plus optional `index`/`source`/`sourcetype`); delivery
  POSTs Splunk HEC JSON events with `Authorization: Splunk <token>` and
  finding fields, masks target/token on reads and preserves masked secrets
  on update. Notification Routes UI adds channel fields; notify/handler
  tests and Playwright `notification-splunk.spec.ts` cover payload/auth,
  validation/masking and UI configuration; GUIDE/API_REFERENCE/OpenAPI
  updated.
- SOC case duplicate merge (migration 89): adds `merged_into_case_id`/
  `merged_at` to `soc_cases`; `POST /api/cases/{case_id}/merge` merges a
  source case into `{target_case_id}` in one `FOR UPDATE` transaction,
  unioning deduplicated linked findings (max 50), closing the source with
  merge linkage, returning `{target, source}` and auditing `CASE_MERGE`.
  Rejects same/closed/already-merged cases (`400`/`409`) and enforces tenant
  isolation. Cases tab adds merge-target selector + Merge action and displays
  merged linkage. Handler/store live Postgres tests and Playwright cases spec
  updated.
- Tenant memberships admin UI: Settings & Admin adds a **Tenant
  Memberships** panel for admins to list grants, grant an active local user a
  role in the caller tenant, update a membership role inline and revoke
  memberships, with inline status/error feedback and a read-only notice for
  non-admin roles. Playwright `tenant-memberships.spec.ts` covers grant,
  role update, revoke and non-admin behavior; GUIDE updated.
- Multi-tenant memberships and tenant switcher (migration 88):
  `tenant_memberships` grants an active local user a scoped role in an
  additional tenant; admin CRUD under `/api/admin/tenant-memberships` with
  `TENANT_MEMBERSHIP_GRANT`/`UPDATE`/`REVOKE` audits and tenant isolation;
  `GET /api/auth/memberships` lists primary/additional scopes and
  `POST /api/auth/switch-tenant` mints a fresh JWT for active local-user
  sessions only (rejects API tokens, env sessions, inactive accounts,
  non-members and archived tenants; audits `TENANT_SWITCH`). Header shows a
  Switch tenant selector for multi-scope users and reloads with the new
  token/role. Memberships participate in DSAR export/purge. Handler/store/live
  Postgres tests and Playwright `tenant-switcher.spec.ts` cover the flow.
- SOC case approval workflow (migration 87): adds `approval_decision`,
  `approval_by`, `approval_at` and `approval_note` to `soc_cases`;
  `POST /api/cases/{case_id}/approval` lets an admin distinct from the case
  creator approve (`pending_approval` -> `resolved`/`approved`) or reject
  (`pending_approval` -> `in_progress`/`rejected`) with an optional note,
  conditionally updates only pending cases, audits `CASE_APPROVE`/`CASE_REJECT`
  and clears prior decision fields when a case re-enters `pending_approval`.
  Cases tab renders approval summaries and inline note + Approve/Reject
  controls for eligible admins. Handler/store/live Postgres tests and
  Playwright cases spec cover separation-of-duties, conflicts and UI flow.
- Fleet Host Infrastructure virtualization: the legacy agent inventory table
  uses a reusable fixed-row-height `useVirtualRows` windowing hook inside a
  520px scroll container (104px rows, 4-row overscan), rendering only the
  visible slice with top/bottom spacer rows and a range indicator; the
  propAssets merge is now O(n) via a host-ID map. Playwright
  `fleet-virtualization.spec.ts` covers a 10,000-asset inventory scrolling
  from row 1 to row 10,000 while keeping rendered rows under 100; GUIDE updated.
- Asset department assignment and organization rollups (migration 86): asset
  metadata gains optional `department_id` validated against same-tenant
  departments on `PUT /api/assets/metadata/{host_uuid}` and registry import,
  exposed in registry export and metadata list filters (`department_id` or
  `unassigned`). `GET /api/org/rollup` returns hierarchy-ordered departments
  with direct and descendant-aggregated asset/open/critical/high finding
  counts plus an unassigned bucket. Asset Metadata panel adds a Department
  selector; Organization tab shows asset/finding rollup columns and unassigned
  summary. Handler/store/live Postgres tests and Playwright
  asset-inventory/departments specs updated.
- OCSF and CEF SIEM export formats: `GET /api/export/ocsf` streams
  caller-tenant findings as OCSF v1.3 Detection Finding NDJSON (class_uid
  2004/type_uid 200401 with severity mapping, product metadata, device,
  observables and unmapped fields) and `GET /api/export/cef` emits ArcSight
  CEF lines with escaped header/extension values and 2-10 severity mapping.
  Async export jobs (`POST /api/exports`) and scheduled reports accept `ocsf`
  and `cef` formats with `/api/exports/{id}/download` filenames and content
  types; Scheduled reports UI adds format options. Handler/export-job tests,
  OpenAPI/API_REFERENCE/GUIDE updates included.
- Tenant organization hierarchy (migration 85): `GET/POST /api/departments`
  and `GET/PUT/DELETE /api/departments/{department_id}` add tenant-scoped
  department/business-unit nodes with unique lowercase code, name, description,
  manager, cost center and parent reference; lists return depth-first hierarchy
  order with computed depth and path, writes require admin, validate
  same-tenant parents, prevent cycles and limit depth to 8, reject duplicate
  codes (`409`) and deleting departments with children (`409`), audit
  `DEPARTMENT_CREATE`/`UPDATE`/`DELETE`, and participate in DSAR export/purge.
  Adds an Organization tab with hierarchy table and admin create/edit/delete
  form (read-only for non-admins). Handler/store/live Postgres tests,
  Playwright `departments.spec.ts` and API_REFERENCE/OpenAPI/GUIDE updates
  included.
- SOC case SLA escalation worker (migration 84): adds `escalated_at` and
  `escalation_count` to `soc_cases` with a partial due index;
  `ClaimOverdueSOCCases` atomically claims overdue open cases past the 4-hour
  cooldown using `FOR UPDATE SKIP LOCKED`; `JANUS_CASE_SLA_INTERVAL` (default
  5m, `0` disables) drives `RunCaseSLAWorker`, which dispatches
  priority-mapped alerts through tenant notification routes with per-escalation
  finding ids and audits `CASE_SLA_ESCALATE`. Cases tab shows `Escalated Nx`
  badges. Config/notify/store live tests and UI/GUIDE/API_REFERENCE/OpenAPI
  updates included.
- Tenant SOC cases (migration 83): `GET/POST /api/cases` and
  `GET/PUT/DELETE /api/cases/{case_id}` manage titles, summaries, queue,
  priority, status workflow, assignee, RFC3339 SLA due time with computed
  overdue flag and deduped linked finding IDs validated against caller-tenant
  findings; list supports status/priority/queue/assignee/overdue/q filters with
  X-Total-Count, writes require operator/admin and audit
  `CASE_CREATE`/`UPDATE`/`DELETE`, and cases participate in DSAR export/purge.
  Adds a Cases tab with create/edit/delete, inline status updates, filters,
  viewer read-only mode and overdue badges. Handler/store/live Postgres tests,
  Playwright `cases.spec.ts` and API_REFERENCE/OpenAPI/GUIDE updates included.
- Tenant custom saved dashboards (migration 82): `GET/POST /api/dashboards`
  and `GET/PUT/DELETE /api/dashboards/{dashboard_id}` store named JSONB widget
  layouts (overview, posture trends, remediation, mitigation windows, risk
  register, findings by severity, asset posture, compliance matrix) with
  per-widget title/width validation, unique tenant names, per-tenant limit 50,
  operator/admin writes, `DASHBOARD_CREATE`/`UPDATE`/`DELETE` audits, tenant
  isolation and DSAR export/purge integration. Analytics adds a Custom
  Dashboards panel with widget composer, create/edit/delete controls and
  read-only viewer mode. Handler/store/live Postgres tests, Playwright
  `custom-dashboards.spec.ts` and API_REFERENCE/OpenAPI/GUIDE updates included.
- Tenant risk register (migration 81): `GET/POST /api/risk-register` and
  `GET/PUT/DELETE /api/risk-register/{entry_id}` maintain 5x5
  likelihood/impact scored entries (computed score) with status, owner,
  category, treatment, optional asset/finding references and review due date;
  list supports status/owner/min_score/q filters with `X-Total-Count`,
  writes require operator/admin, audits `RISK_REGISTER_CREATE`/`UPDATE`/
  `DELETE`, enforce tenant isolation and participate in DSAR export/purge.
  Analytics adds a Risk Register panel with score preview, create, inline
  status updates and delete. Handler/store/live Postgres tests, Playwright
  `risk-register.spec.ts` and API_REFERENCE/OpenAPI/GUIDE updates included.
- Tenant mitigation windows for analytics annotations (migration 80):
  `GET/POST /api/analytics/mitigation-windows` and
  `DELETE /api/analytics/mitigation-windows/{window_id}` store operator/admin
  planned migration or change-freeze ranges with optional RFC3339 overlap
  filtering, validation, tenant isolation, `MITIGATION_WINDOW_CREATE`/`DELETE`
  audit records and DSAR export/purge integration. Analytics adds a Mitigation
  Windows panel (list/add/delete for manager roles). Handler/store/live
  Postgres tests, Playwright `mitigation-windows.spec.ts` and
  API_REFERENCE/OpenAPI/GUIDE updates included.
- Policy Studio scheduled activation UI: pending schedule banner loaded from
  `GET /api/policies`, per-profile local datetime picker and Schedule
  activation action posting `{version, effective_at}` to
  `/api/policies/active` with inline status/error feedback; immediate
  activation clears the banner. Playwright `policy-studio.spec.ts` covers
  scheduling payload/banner behavior.
- Scheduled tenant policy activation (migration 79):
  `POST /api/policies/active` accepts a future RFC3339 `effective_at` to store
  a pending schedule (`GET /api/policies` reports it); immediate activation
  clears pending schedules. A background policy schedule worker
  (`JANUS_POLICY_SCHEDULE_WORKER_INTERVAL`, default 15s) atomically promotes
  due schedules with `FOR UPDATE SKIP LOCKED`, audits `APPLY_POLICY_SCHEDULE`
  and broadcasts tenant `policy_switched`. Config/store/handler/live Postgres
  tests and API_REFERENCE/OpenAPI/GUIDE updates included.
- `janus-server config validate [--json]` CLI subcommand: runs the same
  environment/config-file validation as startup with panic recovery, exits
  non-zero with sanitized errors (or JSON `{ok:false,error}`), and prints a
  non-secret summary of agent auth mode, TLS/HTTPS requirements, LLM
  configuration and config-file presence on success. Unit tests cover valid
  summaries, panic recovery and secret non-disclosure; GUIDE updated.
- Policy Studio maker-checker proposal UI: adds a Policy Change Proposals
  panel with policy-version selector, JSON profile draft editor prefilled from
  the selected profile, note and propose action, pending/decided list, and
  admin-only approve/reject controls (hidden from operators and disabled for
  the requester). Playwright `policy-proposals.spec.ts` covers propose,
  approve, reject and operator read-only controls; GUIDE/CHANGELOG updated.
- Maker-checker policy change proposals (migration 78): `GET/POST
  /api/policies/{version}/proposals` and `POST
  /api/policies/{version}/proposals/{id}/approve|reject` stage tenant policy
  profile changes for separate-admin approval; validation (version match,
  action update/import, note ≤256, max 50 pending), requester-cannot-decide
  guard, cross-tenant 404, already-decided 409, atomic profile+`approved`
  revision application, `POLICY_PROPOSAL_CREATE`/`APPROVE`/`REJECT` audits,
  tenant WS notification and DSAR export/purge integration. Handler tests,
  live Postgres approval/reject/DSAR test and API_REFERENCE/OpenAPI/GUIDE
  updates included.
- LLM daily USD cost budgets (migration 77): tenant LLM configs and env
  defaults add `input_cost_per_million_usd`,
  `output_cost_per_million_usd`, and `max_cost_usd_per_day`; validation
  rejects out-of-range values or a budget without token prices. The LLM
  service totals split input/output tokens from `llm_provenance` since UTC
  midnight and fails closed before provider calls when the estimated daily
  cost reaches the budget (`LLMTokenUsageSplitSince`). Fleet Command Tenant
  LLM Configuration panel exposes the fields with updated Playwright
  coverage; Go/config/live Postgres tests and API_REFERENCE/OpenAPI/GUIDE
  updates included.
- Finding baselines management UI: the Compliance tab now includes a
  Finding Baselines & Suppression panel backed by `/api/finding-baselines`,
  listing scope/rule/algorithm/status/expiry/creator, allowing operators and
  admins to create baselines with optional TTL and revoke them, and showing
  viewers a read-only view. Playwright `finding-baselines.spec.ts` covers
  list/create/revoke and viewer restrictions; GUIDE/CHANGELOG updated.
- Keyset cursor pagination for findings and components: `GET /api/findings`
  accepts an opaque `cursor` for default `severity desc, finding_id asc`
  ordering and `GET /api/components` for default `scan_finished desc,
  host_uuid asc, bom_ref asc, scan_id asc` ordering, returning
  `X-Next-Cursor` on full pages and rejecting incompatible sort/order/offset
  or malformed cursors with `400`; filtered totals remain in `X-Total-Count`.
  Component cursors preserve exact scan timestamps internally. Handler
  contract tests, live PostgreSQL tie-break/mid-walk-insert test and
  API_REFERENCE/OpenAPI/GUIDE updates included.
- Tenant audit pack export: admin-only `GET /api/audit-pack` returns a
  no-store `janus-audit-pack-v1` JSON attachment combining tenant settings,
  active policy profile/revisions, overview, up to 1000 findings, framework
  control results, compliance exceptions, finding baselines, 90-day posture
  snapshots, audit-chain verification and up to 500 recent audit logs, with
  `AUDIT_PACK_EXPORT` audit. Settings & Admin data lifecycle panel adds
  “Download audit pack”; handler/RBAC/sanitization tests and Playwright
  admin-lifecycle coverage added; API_REFERENCE/OpenAPI/GUIDE/ARCHITECTURE
  updated.
- Server-side finding baselines with expiry/revocation audit (migration 76):
  `GET/POST /api/finding-baselines` and `DELETE /api/finding-baselines/{id}`
  manage tenant-scoped baselines keyed by normalized asset_ref/rule/algorithm,
  with reason, optional future `expires_at` or `ttl_hours`, computed
  active/expired/revoked status, 500-entry cap, operator/admin writes,
  `FINDING_BASELINE_SAVE`/`FINDING_BASELINE_REVOKE` audits and DSAR
  export/purge integration. Active baselines exclude matching findings from
  `GET /api/findings` (override with `include_baselined=true`) and from
  Overview counts and scoring. Handler tests, live PostgreSQL
  expiry/revocation/suppression/DSAR test and API_REFERENCE/OpenAPI/GUIDE/
  ARCHITECTURE updates included.
- SBOM import policy assessment: CycloneDX imports now map algorithm
  primitives to policy roles (signature, KEM, key exchange, symmetric, hash,
  MAC, KDF) and numeric parameter sets to key bits, and both CycloneDX and
  SPDX imports assess the synthetic payload under the caller tenant's active
  policy profile before telemetry insert. Responses and `SBOM_IMPORT` audits
  include finding counts; handler tests cover CycloneDX policy findings,
  SPDX local-advisory findings and role/key-bit mapping.
- SPDX 2.x JSON SBOM import: operator/admin `POST /api/imports/spdx` accepts
  SPDX-2.x documents up to 8 MiB / 5000 packages with the same
  `host_uuid`/`source` tenant identity handling as CycloneDX imports, maps
  package names/versions, `primaryPackagePurpose` to component types, PURL
  external references and `DEPENDS_ON`/`DEPENDENCY_OF` relationships to
  component dependencies, and audits `SBOM_IMPORT` with `format=spdx`.
  Handler guard/mapping/error tests and API_REFERENCE/OpenAPI/GUIDE/
  ARCHITECTURE updates included.
- Asset keyset cursor pagination and 50k load coverage: `GET /api/assets`
  accepts an opaque `cursor` for the default `last_seen desc, host_uuid asc`
  ordering, returns `X-Next-Cursor` on full pages, rejects incompatible
  sort/order/offset/cursor values with `400`, and keeps `X-Total-Count` as the
  filtered total. Fixed shadowed tenant filtering on `AssetsPaginated` so the
  fleet inventory query and count are actually tenant-scoped. Added handler
  contract tests and a live Postgres tie-break + 50,000-asset cursor-walk test
  (inserting a newer asset mid-walk verifies no shifts/duplicates); CORS now
  exposes `X-Total-Count`/`X-Next-Cursor`. API_REFERENCE/OpenAPI/GUIDE updated.
- Agent `.janusbaseline` CLI workflow: `janus-agent baseline [PATH]` prints
  stable side-channel fingerprints, `--write` merges generated entries into
  `PATH/.janusbaseline` while preserving existing notes/entries, and
  `--replace` regenerates it; collection ignores the existing baseline so
  baselines can be refreshed. Unit tests cover rendering/merge/dedup and
  baseline-ignoring collection; GUIDE updated.
- Tenant-shared saved findings views (migration 75): `GET/POST
  /api/findings/views` and `DELETE /api/findings/views/{id}` store
  tenant-scoped saved search/SLA/min-confidence/sort views with validation,
  a 100-view cap, operator/admin writes, `FINDING_VIEW_SAVE`/
  `FINDING_VIEW_DELETE` audits, and DSAR export/purge integration. The
  findings saved-views bar now loads/syncs server views (local storage remains
  a fallback for older servers) and disables writes for viewers. Go handler
  tests, live Postgres isolation/DSAR test, Playwright saved-view coverage and
  API_REFERENCE/OpenAPI/GUIDE updates included.
- CBOM component catalog server-side pagination (JT-019): the component table
  now requests 12-row pages from `GET /api/components` with server search and
  name/type/path sort, displays the `X-Total-Count` total with previous/next
  controls, and falls back to the bounded local list when responses omit the
  header. Playwright `components-server-pagination.spec.ts` and GUIDE/CHANGELOG
  updates included.
- Findings dashboard server-side pagination (JT-019): `GET /api/findings` adds
  `status`, `severity_gte`/`severity_lte`, `min_confidence` and `sla_breached`
  filters with `400` validation for invalid confidence/SLA values; the
  findings table now requests 25-row pages from the API with server search,
  sort and filters, displays the `X-Total-Count` total, and falls back to the
  bounded local list when responses omit the header. CSV export applies the
  active filters up to 500 rows. Go handler/live Postgres filter tests,
  Playwright server-pagination spec and API_REFERENCE/OpenAPI/GUIDE updates
  included.
- LLM provider data-residency enforcement (migration 74): tenant LLM configs
  gain optional `provider_region` (`[A-Za-z0-9_.:-]{1,64}`, empty inherits
  `JANUS_LLM_PROVIDER_REGION`), validated/audited and exposed in the Tenant LLM
  Configuration panel. When a tenant sets `data_region`, `/api/llm/analyze`,
  `/api/llm/analyze/batch`, `/api/llm/proxy` and queued batch worker items fail
  closed with `data_residency_mismatch` unless the effective provider region
  matches case-insensitively; `/api/llm/status` reports `provider_region`.
  Handler/worker tests, live Postgres config round-trip and Playwright coverage
  added; API_REFERENCE/OpenAPI/GUIDE/ARCHITECTURE updated.
- Tenant Record of Processing Activities (ROPA) export: admin-only
  `GET /api/tenant/ropa` (no-store JSON attachment) generates a machine-readable
  `janus-ropa-v1` record from live tenant settings/retention/LLM summary without
  secrets, covering data region, legal hold, retention, LLM/binary/memory
  consents, processor host/models/source/active state, five processing
  activities and DSAR endpoints. Settings & Admin data lifecycle panel adds
  “Download ROPA record”; Go handler/RBAC/redaction tests and Playwright
  admin-lifecycle coverage added; API_REFERENCE/OpenAPI/GUIDE/ARCHITECTURE
  updated.
- Tenant consent controls for binary analysis and process-memory scraping
  (migration 73): `consent_binary_analysis` and `consent_memory_scraping`
  (default true) are validated/audited/preserved in tenant settings, exposed in
  Fleet Command Tenant Settings, and enforced on agent remote/fleet config:
  GET responses force disabled capabilities off, PUT requests attempting to
  enable a non-consented capability return `403 consent_required`. Agent
  `AgentScanConfig.EnableBinaryAnalysis` (Go) / `enable_binary_analysis`
  (Rust config + remote apply, default true) lets operators skip binary
  parsing when consent is withdrawn; Config panel adds the checkbox. Tests:
  Go handler + live Postgres settings test, Rust config/comms tests, UI build
  and Playwright tenant-settings/agent-fleet/accessibility specs.
- Agent `.janusbaseline` fingerprint suppression: side-channel scanning reads
  an optional `.janusbaseline` file from each scan root containing SHA-256
  fingerprints (`SHA-256(relative/path|policy_rule_id|algorithm)`, optional
  `sha256:` prefix and trailing notes/comments) and skips matching findings
  across rescans without relying on line numbers. Unit tests and a
  side-channel integration test cover stable path normalization, baseline
  filtering and non-matching entries; GUIDE/CHANGELOG updated.
- Tenant data-residency tag and LLM processing consent (migration 72):
  `tenant_settings` adds optional `data_region` (`[A-Za-z0-9_.:-]{1,64}`)
  and `consent_llm_processing` (default true). Partial PUTs omitting either
  field preserve stored values; admin writes are validated and audited.
  Disabling consent blocks `/api/llm/analyze`, `/api/llm/analyze/batch` and
  `/api/llm/proxy` with `403 consent_required`; `/api/llm/status` reports
  consent and region. Fleet Command Tenant Settings exposes both fields with
  Playwright coverage; Go handler tests and live Postgres persistence/
  isolation test `TestTenantSettingsRegionAndConsentLive` pass.
  API_REFERENCE/OpenAPI/GUIDE updated.
- Findings confidence filter: the findings toolbar adds a minimum-confidence
  selector (Any/50/70/85%) filtering client-visible findings using the
  reported detection confidence, and saved views now persist/restore it
  (backward-compatible with existing stored views). Playwright coverage added
  in `finding-views-undo.spec.ts`; GUIDE/CHANGELOG updated.
- Pagination contract cleanup (JT-019/JT-020): `/api/components` and
  `/api/findings` now always return `X-Total-Count` including the default
  no-params path, clamp oversized `limit` values to the maximum 500 instead of
  resetting to 50/100, and components gain validated `sort`/`order`
  (`name`, `version`, `component_type`, `file_path`, `language`, `bom_ref`,
  `host_uuid`, `scan_finished`) while findings add `hostname`/`host_uuid` sort;
  both queries add deterministic tie-breakers. Handler tests and a live
  Postgres pagination/sort test pass; API_REFERENCE/OpenAPI/GUIDE updated.
- CycloneDX SBOM/CBOM import (JT-051): `POST /api/imports/cyclonedx`
  (operator/admin, ≤8 MiB, validated `bomFormat: CycloneDX` + `specVersion`,
  up to 5000 components including nested components) imports components and
  `cryptoProperties.algorithmProperties` (`primitive`, parameter set, curve,
  mode) as a tenant-scoped synthetic asset through `UpsertAgent`/
  `InsertTelemetry`. Asset identity comes from `?host_uuid=` (cross-tenant
  owner returns `404`) or deterministic `?source=` (`sbom-<hash>`), with
  optional `?hostname=`; audits `SBOM_IMPORT` and returns counts. Go handler
  tests cover mapping, tenant isolation, validation and sanitized store
  errors; API_REFERENCE/OpenAPI/GUIDE/ARCHITECTURE updated.
- Admin demo/sample-data seeding: `POST /api/admin/demo-data` (admin-only,
  caller tenant) upserts a deterministic labelled sample host
  (`janus-demo-<tenant-hash>`) through `UpsertAgent`/`InsertTelemetry` with 2
  components (RSA/SHA-1/ECDSA/AES/X25519), 3 representative findings and one
  TLS 1.2 network observation, audits `DEMO_DATA_SEED`, and returns the
  host/component/finding counts. Settings & Admin adds a Demo and sample data
  panel with a seed action; Go handler/RBAC/error tests and Playwright
  `admin-demo-data.spec.ts` pass; API_REFERENCE/OpenAPI/GUIDE/ARCHITECTURE
  updated.
- LLM evidence DLP guard (`server/internal/llm/dlp.go`): outbound evidence is
  recursively sanitized before verdict/remediation provider calls and prompt
  dry-run rendering, redacting PEM private-key blocks, bearer tokens, common
  API-key formats, secret-like key/value or JSON fields and email addresses
  while preserving valid JSON structure. Unit tests cover JSON redaction,
  non-JSON fallback and dry-run redaction; GUIDE/ARCHITECTURE updated.
- Docker Compose evaluation stack passes through optional host
  `JANUS_ADMIN_PASSWORD`, `JANUS_OPERATOR_PASSWORD` and
  `JANUS_VIEWER_PASSWORD` variables to the server (still fail-closed when
  unset); README and QUICKSTART quickstart updated with accurate current
  feature/tab overview and honest maturity guidance.
- Configurable gRPC stream/connection limits: `JANUS_GRPC_MAX_CONCURRENT_STREAMS`
  (default 256, clamped 1–65535), `JANUS_GRPC_MAX_CONNECTION_IDLE` (default
  15m, 0 disables) and `JANUS_GRPC_MAX_CONNECTION_AGE` (default 1h with 30s
  grace, 0 disables) wire into `grpc.MaxConcurrentStreams` and keepalive
  server parameters; Helm values/configmap expose all three. Config tests
  cover defaults, explicit values and clamping; GUIDE/CHANGELOG updated.
- Per-tenant feature flags (schema 71 `tenant_feature_flags`):
  `GET/PUT /api/tenant/feature-flags` (admin, partial merge, validation,
  audit `TENANT_FEATURE_FLAGS_UPDATE`, DSAR export/purge and tenant purge
  integration) for `llm_analysis`, `scheduled_reports`, `async_exports` and
  `scim_provisioning` (all default enabled). Disabled flags fail closed with
  `403` `code:"feature_disabled"` on LLM analyze/batch/proxy, scheduled-report
  create/update/run, `POST /api/exports` and SCIM endpoints; `/api/llm/status`
  reports `feature_enabled`. Settings & Admin adds a Tenant feature flags panel
  with checkboxes and save; Go handler tests and live PostgreSQL persistence/
  isolation test pass; Playwright `admin-feature-flags.spec.ts` passes.
  API_REFERENCE/OpenAPI/GUIDE/ARCHITECTURE updated.
- Remediation burn-down, velocity and SLA history:
  `GET /api/analytics/remediation?days=1..365` computes tenant-scoped daily
  points (created, resolved, reopened, on-time/late closures, end-of-day open
  count, net change), totals (open/closed, velocity per day, mean time to
  remediate) and SLA summary (open overdue, closed late/on time, breach rate,
  due in next 7/30 days) from current findings, `finding_lifecycle_events`
  (new `TenantLifecycleEvents` store query) and `finding_assignments`.
  Analytics & Reporting adds a remediation burn-down card with KPI tiles, SVG
  burn-down chart and daily activity table; Go handler tests and live
  PostgreSQL tenant isolation/window test pass; Playwright `analytics.spec.ts`
  covers rendering and window refresh. API_REFERENCE/OpenAPI/GUIDE/ARCHITECTURE
  updated.
- Findings saved views and triage undo: findings table adds a Saved views bar
  to save/update, apply and delete named views of search text, SLA-breach
  filter and sort order (tenant-scoped browser local storage, survives
  reload), plus a 10-second undo toast after single-row or bulk status changes
  that restores the previous status (`undo-last-triage`; bulk undo replays the
  original statuses through `/api/findings/bulk-update`). App status updates
  now allow reopening findings (`open`) so undo works end to end; Playwright
  `finding-views-undo.spec.ts` covers persistence/apply/delete, single undo and
  bulk undo, and existing finding-lifecycle/polish specs pass. GUIDE/CHANGELOG
  updated.
- Admin guided setup checklist: `GET /api/admin/onboarding-status`
  (admin-only, caller tenant) computes steps for database reachability, secret
  hygiene (command signing/JWT/tenant KEK), TLS/mTLS enforcement, optional
  OIDC configuration, managed agent enrollment and audit-chain verification,
  returning `ready/completed/total` plus per-step `status/detail/action` section
  anchors without secret values or raw store errors. Settings & Admin renders
  the checklist with status badges, optional markers, section links and a
  refresh action; Go handler tests cover healthy/warning/error states, RBAC,
  method guard and redaction; Playwright `admin-setup.spec.ts` covers rendering
  and refresh. API_REFERENCE/OpenAPI/GUIDE/ARCHITECTURE updated.
- Inline agent finding suppression: source scanners (static regex/string
  analysis and side-channel analysis) recognize comment-scoped
  `janus:ignore` / `janus:ignore-line` markers on a line and
  `janus:ignore-next-line` on the preceding line, skipping all matches on the
  targeted line while ignoring markers inside string literals and ordinary
  identifiers. Detection corpus and unit tests cover suppressed lines,
  next-line directives, string-literal markers and same-line side-channel
  suppressions; GUIDE updated.
- Admin session revocation: `POST /api/admin/users/{username}/revoke-sessions`
  (admin-only, caller-tenant local users, `404` cross-tenant/unknown) mirrors
  the user's hash into `credential_overrides` with a fresh timestamp, advances
  the shared revocation cutoff (second-granular `revocationCutoff`, also used
  by password changes and replica refreshes) so previously issued JWTs are
  rejected across replicas without changing the password, and audits
  `IAM_USER_SESSIONS_REVOKED` without secret material. Settings & Admin local
  users table adds a "Revoke sessions" action; Go handler/auth tests and
  Playwright `admin-console.spec.ts` cover success, tenant isolation, audit,
  token rejection and unaffected users. GUIDE/API_REFERENCE/OpenAPI updated.
- Header global search / quick-jump palette: debounced tenant-scoped queries
  to `/api/search?q=&limit=10` with `Ctrl/Cmd+K` focus shortcut, Escape close,
  grouped Assets/Findings/Components/Certificates results with severity/lifecycle
  badges, no-results/error/loading states and navigation to Fleet Command
  (deep link `?agent=<host_uuid>`), CBOM or Overview. Playwright
  `global-search.spec.ts` covers shortcut/focus, grouped rendering, navigation,
  deep link, empty state and Escape; existing polish/accessibility specs pass.
- Expanded tenant retention purge (schema 70 index): retention purges now also
  remove expired historical `scan_runs` (cascading `scan_components` and
  `finding_occurrences`) and terminal `llm_analysis_jobs` (cascading verdicts,
  provenance and suggestions) scoped to the tenant and cutoff, in addition to
  telemetry payloads, progress events and diagnostics; audit logs remain
  append-only and recent rows/other tenants are untouched, legal hold still
  returns `ErrTenantLegalHold`. Live Postgres `TestRetentionPurgeExpandedLive`
  covers expired vs recent rows, cascades, audit retention and legal hold.
- LLM daily token quotas (schema 69): tenant LLM config adds
  `max_tokens_per_day` and `max_tokens_per_user_per_day` (validated 0-100000000,
  0 = unlimited) plus env defaults `JANUS_LLM_MAX_TOKENS_PER_DAY` /
  `JANUS_LLM_MAX_TOKENS_PER_USER_PER_DAY`; `llm.Service` sums tenant-scoped
  `llm_provenance` tokens since UTC midnight per tenant and per job creator via
  `store.LLMTokenUsageSince` and fails closed before provider calls when a
  quota is reached (no HTTP call); per-tenant services cache tenant scope so
  env-fallback tenants are attributed correctly; UI Fleet Command Tenant LLM
  Configuration panel exposes both quotas. Unit/quota/provider-short-circuit
  tests, live Postgres quota aggregation test, OpenAPI/API reference/GUIDE docs
  updated.
- Security & secret rotation health: admin-only `GET /api/admin/security-health`
  reports checks/warnings for command-signing/JWT/encryption/agent-master key
  configuration (including fallback warnings), TLS/mTLS enforcement, metrics
  token exposure, LLM provider key presence and auth-disabled overrides, plus
  a rotation-procedure reference for each secret class, without returning any
  secret material. Settings & Admin adds a Security & secret rotation health
  panel (checks table, warnings, rotation guide, refresh); Go handler/redaction
  tests and Playwright `admin-security.spec.ts` added; OpenAPI/API reference/
  GUIDE/ARCHITECTURE/CHANGELOG updated.
- Scheduled reports UI in the Analytics & Reporting tab for operator/admin
  roles: schedule table (format, interval, webhook, next run, last status/error,
  enabled toggle, signed indicator), create form (name, format, interval,
  webhook URL, write-only secret), run-now and delete actions with status/error
  handling; Playwright `scheduled-reports.spec.ts` covers list, run-now,
  disable/enable, create and delete flows.
- Scheduled tenant reports (schema 68 `report_schedules`): operator/admin
  `GET/POST /api/reports/schedules` and
  `GET/PUT/DELETE /api/reports/schedules/{id}` manage tenant-scoped schedules
  (format `json` posture summary or `csv`/`sarif`/`cyclonedx`/`siem` export
  artifacts, interval 1-720 hours, SSRF-validated webhook URL, write-only
  HMAC secret masked as `has_secret`; blank update preserves the secret;
  create/update/delete audited). `POST /api/reports/schedules/{id}/run`
  delivers immediately; the background worker (`JANUS_REPORT_WORKER_INTERVAL`,
  default 60s) claims due schedules with `FOR UPDATE SKIP LOCKED`, advances
  `next_run_at`, POSTs with `X-Janus-Event: janus.report`,
  `X-Janus-Report-Schedule`, `X-Janus-Report-Format` and optional
  `X-Janus-Token`/`X-Janus-Signature`, and records last run/status/error.
  Schedules are included in DSAR export (secret stripped) and tenant purge;
  handler/worker tests, OpenAPI/API reference/GUIDE/CHANGELOG updated.
- LLM remediation maker-checker enforcement: `POST /api/llm/suggestions/{id}/apply`
  now refuses (`409`) approvals without a recorded reviewer and rejects
  same-user approve+apply, recording the separation-of-duties error; the LLM
  Analysis suggestion panel hides the apply action for the approving user and
  explains that another operator/admin must apply. Backend refusal/allowance
  tests added; API reference/GUIDE/CHANGELOG updated.
- Settings & Admin data-lifecycle panel: tenant retention days/auto-purge
  editing (`POST /api/retention`), confirmation-gated manual purge reporting
  purged records, legal-hold status and purge disable state (`/api/tenant/settings`),
  DSAR tenant export launch (`/api/tenant/data-export`), confirmation-gated
  tenant archive/restore with typed tenant-id confirmation
  (`/api/tenant/archive`/`restore`) and PostgreSQL backup/restore command
  reference. Playwright `admin-lifecycle.spec.ts` covers save, purge, legal
  hold refresh, export popup and archive/restore; existing admin specs pass.
- Prometheus exemplars on the HTTP latency histogram: when OTLP tracing is
  active, `janus_http_request_duration_seconds_bucket` samples include
  `# {trace_id="<id>"} <value> <timestamp>` for the latest sampled request in
  that bucket (per normalized route), matching the echoed `traceparent`
  response header; new `metrics.ObserveHTTPWithTrace` API and unit/tracing
  tests cover exemplar rendering, bucket placement and disabled-trace behavior.
  GUIDE/CHANGELOG updated.
- Analytics & Reporting dashboard tab: tenant posture trends over a selectable
  7/30/90/365-day window with latest readiness and readiness/findings/critical/
  stalled deltas, an accessible SVG readiness trend chart, recent snapshot
  table, operator/admin "Capture snapshot" action (`POST /api/analytics/snapshot`)
  and a host scan-to-scan diff viewer (`GET /api/analytics/scan-diff`) showing
  component new/removed/changed and finding new/resolved/regressed/persisting
  results. Playwright `analytics.spec.ts` mocks trends, snapshot and diff
  flows; GUIDE/ARCHITECTURE/CHANGELOG updated.
- Arremon observability assets: new `deploy/observability/arremon-dashboard.json`
  Grafana dashboard (requests/status/latency, TLS handshakes/failures, gateway
  auth failures by reason, rate limiting by scope, proxy cache hit ratio,
  upstream failures/retries/5xx, offload queue depth, site/route state) and an
  `arremon-edge` Prometheus alert group in
  `deploy/observability/prometheus-rules.yml` (down, 5xx ratio, TLS handshake
  failures, auth failure spike, rate limiting, upstream failures/retries,
  offload backlog) with matching `docs/RUNBOOKS.md` procedures; the fleet
  dashboard's Arremon panel now uses the real `arremon_requests_total` /
  `arremon_requests_5xx_total` series. GUIDE/SLO/ENTERPRISE docs updated.
- LLM prompt governance slice: `GET /api/llm/prompts` exposes versioned prompt
  metadata + SHA-256/char counts, `GET /api/llm/evals` reports deterministic
  offline injection-defense results over the embedded corpus (with prompt
  versions and per-case markers/pass flags; explicitly not a live-provider
  accuracy claim), and operator/admin `POST /api/llm/prompts/dry-run` renders
  exact system/user messages plus injection markers for evidence JSON (64 KiB
  cap) without any provider call. LLM Analysis adds a Prompt Registry & Offline
  Eval panel with prompt metadata, eval metrics and dry-run preview; unit tests
  and Playwright coverage added; OpenAPI/API reference/GUIDE/CHANGELOG updated.
- Settings & Admin console additions: OIDC SSO configuration panel backed by
  `GET/PUT/DELETE /api/admin/oidc-config` (issuer, client ID/secret masked,
  redirect URL, scopes, allowed domains, group claim/role mappings; save/remove
  with validation errors) and a Documentation & setup panel linking public
  quickstart/guide/API/runbook docs with a day-2 checklist; Playwright coverage
  verifies edit/save/remove and masked secret preservation.
- Per-tenant LLM provider configuration (schema 67 `tenant_llm_configs`):
  admin-only `GET/PUT/DELETE /api/tenant/llm-config` stores enabled/capability
  mode, SSRF-validated base URL, AES-256-GCM encrypted API key
  (`JANUS_SECRET_ENCRYPTION_KEY`/`_FILE`, defaulting to the command signing
  key), models, request/token budgets and timeout per tenant; responses only
  expose `api_key_configured`/`config_source`. Tenant configs override server
  env for analyze/analyze-batch/durable batch workers/proxy/test-connection and
  status, fail closed when disabled or undecryptable, are audited without
  secrets, included in DSAR export with ciphertext stripped, and editable in
  the Fleet Command Tenant LLM Configuration panel. Unit/live/Playwright
  coverage added; docs/OpenAPI/GUIDE/API reference updated.
- Secret-management documentation: GUIDE maintenance section now documents
  rotation behavior for command-signing/JWT/per-agent/local-user/LLM secrets
  and a file-based integration pattern for external Vault/KMS providers
  (systemd credentials, Kubernetes secrets/CSI, Docker secrets, Vault Agent),
  clarifying that Janus intentionally consumes secrets only via env/`*_FILE`.
- Global search trigram indexes (schema migration 66): installs `pg_trgm` and
  adds 16 GIN trigram indexes across asset identity/DNS/IP, asset-metadata
  owner/business service, finding title/description/algorithm/policy rule,
  latest-scan component name/BOM ref/path and TLS certificate
  subject/issuer/target columns. Search queries drop the redundant explicit
  `ESCAPE` clause so the planner can use the trigram indexes while escaped
  wildcard queries remain literal. Live Postgres integration test seeds 2,000
  assets, verifies all four search categories, tenant isolation, wildcard
  escaping, index existence/plans and a 5s latency bound (measured ~10-13 ms
  locally); docs/CHANGELOG updated.
- Disposable PostgreSQL integration CI job (`postgres-integration` with a
  `postgres:16-alpine` service) and `make test-postgres` target running the
  live store integration suite via `JANUS_TEST_DATABASE_URL` (schema
  migrations, cross-replica migration drain and NOTIFY delivery, tenant reads,
  rescan idempotency, wave plans, policy revisions/telemetry); GUIDE and CI
  coverage summary updated.
- Trusted reverse-proxy client IP resolution (`JANUS_TRUSTED_PROXIES`,
  comma-separated IPs/CIDRs validated at startup): requests from trusted peers
  resolve the effective client IP from `X-Forwarded-For` using the right-most
  untrusted hop, ignore forwarding headers from untrusted peers and fail closed
  to the socket peer on malformed chains. Rate limits (global, credential and
  heartbeat), login audit records and structured request logs (`client_ip`) use
  the resolved IP. Unit tests cover spoofed headers, multi-proxy chains, IPv6,
  malformed chains, middleware ordering, host rate limits and login audit;
  GUIDE/ARCHITECTURE/env example updated.
- Policy governance slice (schema migration 65 `tenant_policy_revisions`):
  tenant-scoped immutable snapshots appended on create/update/import/rollback,
  backfilled for existing profiles at migration. New operator/admin APIs:
  `GET /api/policies/{version}/revisions`, `GET .../revisions/{id}`,
  `GET .../diff?from=&to=` (defaults to previous vs latest), audited
  `POST .../rollback` (`ROLLBACK_POLICY_PROFILE`, restores as a new revision)
  and `POST /api/policies/dry-run` (`{version}` or inline `{profile}`,
  `max_hosts` 1-2000) which re-evaluates each active tenant asset's latest
  stored telemetry offline under active and candidate profiles (OSV network
  skipped) and reports added/removed/severity-changed findings with sample
  limits and truncation flags. Policy Studio adds Preview impact, revision
  History, Compare revisions and Restore controls; snapshots are included in
  tenant DSAR export/purge; OpenAPI/API reference/architecture/guide updated;
  unit tests, live Postgres migration/history/dry-run verification and
  Playwright policy governance coverage added.
- Durable signed webhook integration hub slice (schema migration 64
  `webhook_deliveries`): critical findings enqueue per-webhook deliveries
  instead of fire-and-forget sends; background worker
  (`JANUS_WEBHOOK_WORKER_INTERVAL`, default 2s) claims due rows with
  `FOR UPDATE SKIP LOCKED`, POSTs with `X-Janus-Event`,
  `X-Janus-Delivery-ID`, `X-Janus-Event-ID`, optional `X-Janus-Token` and
  `X-Janus-Signature: sha256=<HMAC-SHA256>`, retries with exponential backoff
  from `JANUS_WEBHOOK_RETRY_BASE` (default 5s, cap 1h) up to 5 attempts then
  `dlq`, and prunes old terminal rows. New tenant-scoped APIs: event/signing
  catalog `GET /api/webhooks/events`, synthetic signed `POST /api/webhooks/test`
  (audit `WEBHOOK_TEST_SEND`), delivery list/detail
  `GET /api/webhooks/deliveries[/{id}]`, and operator redrive
  `POST /api/webhooks/deliveries/{id}/retry` (audit `WEBHOOK_DELIVERY_RETRY`,
  409 delivered, 404 cross-tenant). Deliveries included in DSAR export/purge;
  Fleet Command webhook console adds optional signing secret, Send test,
  recent deliveries with status/attempts/error and Retry; Playwright coverage
  plus unit/live Postgres verification (signed delivery, 5-attempt DLQ,
  operator retry, restart durability — WEBHOOK-LIVE-OK); OpenAPI/API
  reference/architecture/guide updated.
- Dashboard **Settings & Admin** tab: role-aware admin console showing system
  health/API/dashboard versions and release-check results, local-user
  create/update/delete, scoped API-token creation with one-time plaintext
  display and revoke, tenant list/create, audit-log filtering, hash-chain
  verification and JSON/CSV export, one-time agent enrollment token mint/revoke,
  and tenant-scoped agent diagnostics viewing/download. Non-admin roles see an
  access notice and no admin API calls; Playwright coverage verifies admin and
  non-admin flows. Docs updated (ten dashboard tabs).
- Durable tenant-scoped LLM analysis batches (schema migration 63:
  `llm_batches`/`llm_batch_items`): `POST /api/llm/analyze/batch` persists the
  batch and per-finding items with a configurable TTL
  (`JANUS_LLM_BATCH_TTL`, default 7 days); a background worker
  (`JANUS_LLM_BATCH_WORKER_INTERVAL`, default 2s) claims queued items with
  `FOR UPDATE SKIP LOCKED` across replicas, reclaims stale leases, rebuilds
  metadata-only evidence server-side, and records results/errors; queued work
  survives restarts. `GET /api/llm/batches` lists tenant batches,
  `GET /api/llm/batches/{id}` returns computed counts/status/jobs/errors, and
  operator/admin `POST .../cancel` (audit `LLM_BATCH_CANCEL`) or `POST .../retry`
  (audit `LLM_BATCH_RETRY`, 409 guards) manage items. Batches/items are included
  in tenant DSAR export/purge. Unit tests cover creation/dedup/audit, tenant
  isolation, list/status/cancel/retry guards, worker processing/failure/disabled
  LLM; live Postgres verified restart durability, cancel skip, retry completion
  and TTL pruning (LLM-BATCH-LIVE-OK). OpenAPI/API reference/architecture/guide
  updated.
- Fleet Command **Tenant Settings** dashboard panel: admin editing of
  display name, primary color, support email/URL, API-token/local-user
  quotas and legal hold (reason required while active, disabled when
  released), with read-only view for non-admins; Playwright coverage
  verifies loading, save payload and legal-hold UI state.
- Tenant archive/restore lifecycle: `POST /api/tenant/archive` (admin,
  explicit confirmation, default/purged/already-archived guards, audit
  `TENANT_ARCHIVE`) sets `status=archived`; archived/purged tenants are
  denied normal API/API-token access and new local/OIDC logins while
  restore, DSAR export and DSAR purge remain reachable; `POST
  /api/tenant/restore` reactivates archived tenants (`TENANT_RESTORE`
  audit), purged tenants cannot be restored. Handler tests cover guards,
  audit, API guard exemptions, login rejection; live Postgres tenant
  archive -> API/login block -> export allowed -> restore -> re-login
  verified (TENANT-ARCHIVE-LIVE-OK); docs/OpenAPI/PRIVACY updated.
- Agent update maintenance windows and rollout UI (schema 62 adds
  `maintenance_start`/`maintenance_end` to `agent_update_policies`):
  admins set an optional UTC `HH:MM` window (both-or-neither, start≠end,
  wrapping midnight supported); `/api/agent/upgrade` gates agents outside
  the window and includes `maintenance_start`/`maintenance_end`/
  `maintenance_open` in `rollout_policy`; validation, audit details,
  eligibility-at-time tests and live Postgres policy/window reporting
  verified. The Fleet
  Command dashboard adds an **Agent Update Rollout** panel (channel,
  rollout percent, pause, maintenance window, agent version inventory)
  with Playwright coverage.
- Asynchronous export jobs (schema 61 `export_jobs`): `POST /api/exports`
  queues tenant-scoped `cyclonedx`/`csv`/`sarif`/`siem` artifacts (`202`,
  audit `EXPORT_JOB_CREATE`); background worker (`JANUS_EXPORT_WORKER_INTERVAL`,
  default 2s, `0` disables) claims jobs with `FOR UPDATE SKIP LOCKED`,
  reuses the synchronous export handlers, stores artifacts for 7 days and
  marks failures; `GET /api/exports` (metadata list), `GET
  /api/exports/{job_id}` (status) and `GET /api/exports/{job_id}/download`
  (completed-only `409`, no-store attachment, audit `EXPORT_JOB_DOWNLOAD`)
  enforce tenant isolation; expired jobs pruned; jobs included in tenant
  DSAR export/purge; handler tests + live Postgres worker round-trip verified.
- Tenant legal hold (schema 60 adds `legal_hold`/`legal_hold_reason` to
  `tenant_settings`): admins can enable a hold with a required reason (≤256
  chars, cleared on release) via `PUT /api/tenant/settings`; while held,
  DSAR `DELETE /api/tenant/data` and manual/scheduled retention purges return
  `409`/are skipped, hold changes are audited and included in DSAR exports;
  handler tests cover validation, normalization, tenant isolation, audit,
  DSAR/retention 409 handling, and live Postgres verification confirms the
  block/skip behavior.
- Posture analytics (schema 59 `posture_snapshots`): `POST
  /api/analytics/snapshot` (operator/admin, audit `POSTURE_SNAPSHOT_CAPTURE`)
  stores tenant fleet/readiness snapshots; `GET /api/analytics/trends`
  returns chronological points with configurable `days`/`limit` and
  first-to-last deltas; `GET /api/analytics/scan-diff` compares two scans (or
  the latest two) for a host, reporting component new/removed/changed and
  finding new/resolved/regressed (severity increase)/persisting with
  tenant-scoped host/scan validation; handler tests, full Go suite/vet and
  claims/OpenAPI checks pass, live Postgres snapshot/trend/diff flow verified.
- Dashboard **Asset Metadata** panel in the agent detail drawer
  (`ui/src/components/AssetMetadataPanel.tsx`): view/edit owner, business
  service, criticality, tags, lifecycle status and decommission reason,
  save/clear through the tenant metadata APIs, and show recent snapshot
  history with actor/time; Playwright coverage mocks the metadata flow and
  verifies save/clear payloads, state updates and history rendering.
- Asset metadata history (schema 58 `asset_metadata_history`): every metadata
  upsert records an `updated` snapshot and deletion records a `deleted`
  snapshot of prior values with actor/timestamp; `GET
  /api/assets/metadata/{host_uuid}/history` returns the latest 200 snapshots
  newest-first for caller-tenant assets (`X-Total-Count`, no-store), history is
  included in tenant DSAR export/purge and cascades with the asset; handler
  tests and live Postgres round-trip/deletion verified.
- Asset registry import/export: `GET /api/assets/registry/export` returns
  tenant assets with host identity plus lifecycle metadata (`X-Total-Count`,
  no-store, audited) and `POST /api/assets/registry/import` applies batch
  partial metadata updates by `host_uuid` (operator/admin, 1–1000 entries,
  caller-tenant assets only, duplicate-id detection, all-or-nothing field
  validation with per-index errors, dry-run mode, normalized values, per-asset
  `source=registry_import` audits + `ASSET_REGISTRY_IMPORT` summary); unit
  tests cover validation, dry-run, cross-tenant isolation, audits and export
  round-trip, and live Postgres export/import round-trip is verified.
- Certificate inventory and expiry alerts: tenant-scoped
  `GET /api/certificates` listing with computed `state`
  (`expired`/`expiring_30d`/`expiring_90d`/`valid`/`unknown`) and
  `days_until_expiry`, ordered by soonest expiry, with `state`/`host_uuid`/`q`
  filters and `limit`/`offset` paging (`X-Total-Count`); background expiry
  worker (`JANUS_CERT_ALERT_INTERVAL`, default 12h, `0` disables) dispatches
  severity 5/4/3 alerts for expired and 30/90-day certificates through each
  owning tenant's notification routes using stable per-bucket finding ids for
  dedup/quiet-hours/retry; handler, alert-bucket, tenant-isolation and dedup
  tests added and live Postgres inventory verified.
- Tenant-scoped global search: `GET /api/search?q=&limit=&type=` returns
  grouped assets (including lifecycle owner/service/tags), findings, latest
  scan components and TLS certificates with case-insensitive matching,
  validation, per-category limits (1–50, default 20), optional type filtering
  and cross-tenant isolation; handler tests and live Postgres query verified.
- Asset lifecycle metadata (schema 57 `asset_metadata`): tenant-scoped
  `GET /api/assets/metadata` list with lifecycle/criticality/owner/service/tag/
  full-text filters and `GET/PUT/DELETE /api/assets/metadata/{host_uuid}` for
  `owner`, `business_service`, `criticality`, deduplicated/sorted `tags` (max
  32), `lifecycle_status` (`active`/`quarantined`/`decommissioned`) and
  `decommission_reason`; validation, operator/admin write gating, tenant
  isolation, `ASSET_METADATA_UPDATE`/`ASSET_DECOMMISSION`/`ASSET_RECOMMISSION`/
  `ASSET_METADATA_DELETE` audit; decommissioned assets excluded from Overview
  fleet/readiness scoring; metadata included in tenant DSAR export/purge.
  Handler tests cover defaults, filtering, isolation, validation, role gates,
  lifecycle transitions and audits; live Postgres migration/API/overview
  exclusion verified.
- Per-tenant agent update rollout policy (schema 56
  `agent_update_policies`): `GET/PUT /api/tenant/update-policy` with
  `channel` (default `stable`), `rollout_percent` (0-100) and `paused`, admin
  partial-update validation, tenant isolation and
  `AGENT_UPDATE_POLICY_UPDATE` audit; `/api/agent/upgrade` resolves the
  host's tenant, applies channel/paused/percentage rollout gating (no
  artifacts and `auto_upgrade_available:false` when ineligible, plus a signed
  `rollout_policy` summary) and the agent sends its `update_channel`
  (`JANUS_UPDATE_CHANNEL`). Tests cover policy validation/permissions/audit,
  rollout helper distribution/determinism, signed ineligible responses and
  eligible artifact delivery; agent suite 118 tests/clippy clean; docs/OpenAPI
  updated.
- Tenant data export and purge APIs for DSAR/self-service lifecycle:
  `GET /api/tenant/data-export` returns a tenant-scoped JSON bundle with
  password/MFA hashes, token hashes, OIDC client secrets, agent key material,
  webhook secrets and LLM API keys stripped (raw telemetry payload blobs
  summarized) and is audit-logged; `DELETE /api/tenant/data?confirm=<tenant>`
  atomically purges the caller tenant's operational data with per-table counts,
  retains a `status=purged` tenant tombstone plus the append-only `audit_logs`
  trail, records `TENANT_DATA_PURGE`, requires admin and rejects `default` or
  missing/mismatched confirmation. Handler tests cover role gating, tenant
  scoping, secret-free fixtures, confirmation/tombstone guards, 404/500 paths
  and audit entries; live PostgreSQL run verified export sections, secret
  stripping, purge counts, tombstone, retained audit and default-tenant 409.
- SCIM 2.0 provisioning API under `/scim/v2` (tenant-scoped admin bearer
  credential): discovery (`ServiceProviderConfig`, `ResourceTypes`,
  `Schemas`), `Users` list/filter/paginate/create/read/replace/patch/delete
  with `externalId`/`email` profile storage (schema 55
  `scim_user_profiles`), optional password (`!sso` placeholder when omitted),
  quota and last-active-admin/self-delete guards, and fixed role groups
  (`admin`/`operator`/`viewer`) with membership patches that update user
  roles (`admin` > `operator` > `viewer` precedence). All operations are
  tenant-isolated, `admin`-gated, SCIM-error-shaped and audit-logged as
  `SCIM_*`; tests cover discovery/gating, lifecycle/filters/pagination/
  isolation/validation, password hashing/session invalidation, quota, last
  admin protection and group role mapping.

- Apache-2.0 `LICENSE`/`NOTICE`, contributor/community/governance documentation,
  issue/PR templates, CODEOWNERS and Dependabot configuration.
- `GET /api/agent/config` and `GET /api/agent/scan-command` handlers (agent remote
  configuration and immediate dashboard rescan control).
- File-backed secrets: `JANUS_<ROLE>_PASSWORD_FILE`,
  `JANUS_<ROLE>_PASSWORD_HASH_FILE`, `JANUS_DATABASE_URL_FILE`.
- Security headers (CSP, nosniff, frame-ancestors, referrer/permissions policy,
  HSTS on TLS) for API and dashboard responses.
- PostgreSQL-backed migration-command delivery queue for multi-replica HA and
  cross-replica WebSocket event fan-out via PostgreSQL NOTIFY.
- Hourly retention purge worker; audit logs are kept append-only.
- Local user directory (schema 48) with tenant-scoped admin CRUD, bcrypt login
  lockout (5 failed attempts / 15 min), login audit entries, TOTP MFA
  enroll/verify/disable, and scoped SHA-256-hashed `jn_` API tokens.
- Per-tenant OIDC single sign-on (schema 52): authorization-code + PKCE flow,
  single-use hashed state/nonce, SSRF-safe discovery/token/JWKS requests,
  RS/PS/ES/EdDSA ID-token verification, domain/group role mapping and JIT local
  user provisioning (`!sso` password placeholder); admin config masks secrets.

### Changed

- Finding triage statuses are canonical across API/UI (`open`, `accepted_risk`,
  `false_positive`, `remediated`); triage requires operator/admin and records the
  actor from the JWT. UI no longer persists statuses in localStorage.
- Agent heartbeat and diagnostics upload require host-bound agent authentication;
  heartbeat/diagnostics validate `host_uuid` and unknown hosts return 404.
- Per-agent identities are bound to enrolled `host_uuid` values in HTTP and gRPC;
  `agent enroll` now requires `--host-uuid`.
- Agent command execution rejects wrong-host and replayed commands (persistent
  ledger); agent requests send authentication headers on heartbeat/diagnostics.
- Raw `/api/llm/proxy` requires operator/admin, an enabled LLM capability mode,
  bounded responses, and disables redirect following.
- Plaintext gRPC on non-loopback binds is refused unless
  `JANUS_ALLOW_INSECURE_GRPC=true` is explicitly set for local development.
- Webhook secrets are masked on GET; audit-log listing/export is admin-only;
  finding child/detail routes enforce tenant ownership.
- Helm chart requires real credentials/secrets, wires HSM mode/slot variables
  correctly, supports existing secrets, and includes optional PDB/NetworkPolicy;
  server image builds with cgo-enabled PKCS#11 support and canonical version
  ldflags.
- PR CI pins Go 1.26.x / Rust 1.96.0 and runs formatting, vet/race, clippy, UI
  build, docs/claims checks and proto drift; release workflow injects the correct
  version package ldflags.

### Fixed

- First-run onboarding banner hint text (`docs/QUICKSTART.md`) now uses the
  darker muted foreground (`#4d594f`) on the green banner background, raising
  contrast from 4.46:1 to meet WCAG AA 4.5:1 for 12px text (surfaced by the
  new axe checks on the Cases tab).
- `writeError` now maps `*http.MaxBytesError` (including wrapped errors) to
  `413` `{"error":"request body exceeds maximum size","code":"request_body_too_large"}`
  instead of generic `500` with a spurious internal-error log. Handlers using
  `bodyLimit` and delegating JSON decode errors to `writeError` (such as
  `POST /api/migrations/enqueue`) now report an accurate client status for
  bodies over the 8 MiB cap while small requests are unaffected.
- `PUT /api/findings/{id}/status` now returns `400` on malformed/oversized JSON
  bodies (capped at 8 KiB) and on `status` values outside `open`,
  `accepted_risk`, `false_positive`, `remediated` (previously surfaced as
  generic `500`), returns `404` if the finding disappears between the scope
  check and update, and guards `wsHub` nil before broadcasting. Matches the
  existing OpenAPI schema and API reference; OpenAPI now also documents the
  `200` response body, `403`/`404` and marks `updated_by` deprecated/ignored.
- Server and agent policy evaluation now normalize TLS version spellings
  (`TLSv1.2`, `TLS1_2`, `TLS13`, etc.) and fail closed on unknown values when
  checking whether TLS 1.3 is required, so observations reported as
  `TLSv1.2` correctly emit `JANUS-NET-002`. Policy unit tests cover CNSA
  rules, network/TLS rules, local advisories, version comparison and OSV
  client/helper behavior (policy package coverage raised to 76.3%, total
  48.3%), restoring the Server CI coverage floor.
- Accessibility hardening from new axe-core Playwright gate: finding rows no
  longer nest focusable controls inside `role="button"` (title is now a real
  button opening the drawer), Fleet selects have accessible names, download/
  theme controls include their visible text in accessible names, high-risk
  severity badge/light-dark contrast ratios pass AA, dark-theme text-dim
  variable raised for contrast, and agent status/last-seen/real-time labels
  use AA-contrast colors in both themes. `@axe-core/playwright` dev dependency
  and `ui/tests/accessibility.spec.ts` scan Overview, Fleet Command,
  Settings & Admin and Compliance light + Overview dark with zero
  serious/critical violations; ACCESSIBILITY/GUIDE/ARCHITECTURE updated.
- Agent update health check retries transient `ETXTBSY` (and Windows sharing
  violations) while a freshly swapped binary's descriptor is still being
  released by a concurrent fork/exec, preventing spurious auto-update
  rollbacks; regression test holds a writable descriptor and verifies retry.
- Dashboard asset pagination clamp (`AssetsPaginated` previously capped requests
  to 50), asset filter/sort query handling with `X-Total-Count`.
- Readiness score excludes triaged findings from open critical/high counts.
- `JANUS_AGENT_STALL_SECONDS` is now honored instead of hardcoded five-minute
  thresholds.
- Password-change session revocation propagates across replicas via shared store
  refresh.
- Audit-log listing and JSON/CSV export are tenant-scoped (schema 49); entries
  carry the caller tenant and login audit records use the resolved account tenant.
- Policy profiles, activation and audit history are tenant-scoped (schema 50):
  tenant overrides shadow built-ins only for that tenant, activation changes
  identity/SIEM/compliance profiling only for the caller tenant, and telemetry
  assessment resolves the tenant active profile (or per-agent policy version)
  without sharing overrides across tenants.
- Readiness scoring is a documented, versioned `readiness-v2` formula (schema 51)
  with explainable per-severity/stalled/remediation breakdown, grace-period
  exclusion, and per-tenant weights/bonus/grace configuration via
  `/api/readiness/config`; the dashboard Safety Score tooltip uses the served
  config and formula.
- Schema 53 adds composite query indexes for tenant/status/severity/time listing
  paths, and `JANUS_DB_STATEMENT_TIMEOUT_MS` applies a default 30s PostgreSQL
  statement timeout to pooled connections.
- Operations documentation now maps every Prometheus alert to a runbook section
  (`scripts/verify-alert-runbooks.py` gates CI), adds missing webhook/ingest-lag/
  DB-pool/audit-write runbooks, and ships incident severity, rollback, postmortem,
  on-call handoff and drill-log templates in `docs/INCIDENT_RESPONSE.md`.
- Legal/contributor artifacts: DCO sign-off in CONTRIBUTING, plus public privacy
  notes, accessibility statement, cryptography export-control notice and a
  legal-review-required DPA template under `docs/` (trademark and NOTICE were
  already present).
- CI now enforces critical Go package coverage floors and uploads coverage
  profiles/artifacts; a scheduled nightly workflow runs the full Linux gate, Go
  policy fuzz smoke and agent regression tests.
- Agent config parsing no longer requires an inline `command_signing_key`
  when the key is provided through `command_signing_key_file` (or the
  environment); `command_signing_key` defaults to empty at parse time and is
  still validated before use. Agent suite: 118 tests, clippy `-D warnings`.
- Agent-side signed auto-update: opt-in `auto_update` /
  `JANUS_AUTO_UPDATE` and `update_check_interval_seconds`; verifies the
  HMAC-signed update manifest with the command signing key, rejects
  unsigned/tampered/replayed manifests via a timestamp watermark, enforces the
  signed artifact size/SHA-256, swaps the binary atomically with a `.prev`
  backup, runs a `--version` health check with automatic rollback on failure,
  and re-execs on Unix; `/api/agent/upgrade?host_uuid=` now accepts host-bound
  agent auth and the query-path advisory no longer overwrites the signed
  recommended version. Agent tests: 117 pass; clippy `-D warnings` green.
- Signed agent update distribution (`JANUS_AGENT_UPDATE_DIR`,
  `JANUS_AGENT_UPDATE_VERSION`): `/api/agent/upgrade` manifests now include an
  HMAC-signed sorted artifact catalog (`os`, `arch`, `sha256`, `size`, URL) and
  `GET /api/agent/upgrade/artifact/{os}/{arch}` streams configured binaries
  under host-bound agent auth with `X-Checksum-SHA256`; tests cover manifest
  signing, artifact discovery/ordering, download headers, invalid/missing
  platforms and agent-auth gating.
- Tenant settings API (schema 54, `GET/PUT /api/tenant/settings`): per-tenant
  branding (`display_name`, `primary_color`), support contacts (`support_email`,
  `support_url` with SSRF-safe URL validation) and `max_api_tokens` /
  `max_local_users` quotas enforced when minting API tokens or creating local
  users; admin-only writes, tenant-isolated reads, audit-logged.
- Admin enrollment-token API (`GET/POST/DELETE /api/admin/enrollment-tokens`)
  mints, lists and revokes tenant-scoped one-time agent tokens (`jen_…`,
  SHA-256 hash stored only, optional host binding/TTL, computed status,
  audit-logged without raw token); viewer access is forbidden and cross-tenant
  revoke returns 404.
- Added dependency-free OTLP/HTTP JSON tracing (`JANUS_OTLP_ENDPOINT`,
  `JANUS_TRACES_SAMPLE_RATIO`): W3C traceparent continuation + response header,
  spans for HTTP routes and gRPC unary/stream RPCs with status/duration/tenant
  attributes, bounded queue + shutdown flush; unit tests cover propagation,
  OTLP export, error status, unsampled parents and disabled mode.
- Agent TOML now accepts `command_signing_key_file` (relative paths resolve against
  the config directory; env overrides still win), letting deployments keep the
  HMAC key in a separate 0600 file instead of embedding it. Agent tests: 109 pass;
  clippy `-D warnings` green.
- Helm chart hardening: image tags default from `Chart.AppVersion` instead of
  hardcoded versions; optional TLS Secret/file mounts (`JANUS_TLS_*`, client CA),
  CPU HPA and scheduled `pg_dump` backup CronJob/PVC templates with fail-closed
  validation and expanded Helm lint/template checks (verified with Helm 3.18.6).
- Server toolchain is pinned to Go 1.26.12 with updated dependencies
  (`pgx` v5.14.1, `grpc` v1.86.0, `x/crypto` v0.62.0, `x/net` v0.65.0,
  `x/text` v0.45.0, `x/sys` v0.51.0, `circl` v1.6.5, `pkcs11` v1.1.2),
  clearing reachable `govulncheck` findings.
- Agent Rust dependencies are patched (`fips204` 0.5.2, `rusqlite` 0.44 /
  `libsqlite3-sys` 0.41, `rustls` 0.23.49, updated quinn/h2/serde_json/url), so
  `cargo audit` reports no vulnerabilities; scanner TLS clients use an explicit
  ring provider with `builder_with_provider`.
- UI production/dev dependencies are refreshed for `npm audit` (0 vulnerabilities),
  CI installs Go 1.26.12 explicitly (matching the module toolchain) so stdlib
  fixes are present, and the Windows service installer reports SCM status plus
  service log tail when startup fails.
- OpenSSF Scorecard runs from a checksum-verified release binary and uploads JSON
  results instead of pulling a container image; script execute bits, container
  build context, hosted Linux L0 membership, and the Windows service test binary
  ACL/install path are corrected for CI. The agent image no longer copies a
  non-existent prompts directory (or advertises a nonexistent prompts env), and
  the compose evaluation stack explicitly enables loopback-only-exempt insecure
  gRPC for its Docker network.
- `janus-server --version` / `--help` work without runtime secrets; `janus-agent
  --version` added.
- Detection: side-channel EarlyExit-Compare restricted to crypto context and test
  paths skipped, reducing false positives.

## 0.14.0

Initial public baseline (see repository history for the full feature set).