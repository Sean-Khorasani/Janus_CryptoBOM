# Accessibility Statement

Janus CryptoBOM aims to make the dashboard and documentation usable by people
with diverse abilities. The dashboard uses semantic HTML landmarks, labeled
controls, keyboard-operable dialogs/tabs, focus styles, and color contrast
tuned for its light and dark themes. Automated browser scenarios cover core
workflows.

## Current status and known gaps

- The dashboard ships a header locale selector for `en`, `fa`, `zh` and `es`
  with persisted selection, `html[lang]`/`html[dir]` updates and right-to-left
  layout for Persian (`fa`, `dir="rtl"`). Navigation, tab labels and shell
  strings are translated; header chrome, Overview metrics/certificate health,
  scan coverage/evidence freshness, Compliance tab (posture matrix, exceptions
  and finding baselines), CBOM viewer tables/pagination, the shared findings
  table (toolbar, saved views, bulk actions, table headers/status labels,
  pagination, usage/verdict badges and finding-drawer labels/actions),
  Organization tab department hierarchy/form/rollup table, Overview agent
  status cards/empty state, agent configuration dialog labels/help/status
  messages, finding lifecycle timeline drawer (history, assignment, comments,
  event/status labels and messages), finding remediation blueprint
  recommendations/steps (code examples remain canonical), Fleet Command Agent
  Inventory table/filters/bulk-selection/detail drawer, Fleet Command Tenant
  Settings panel (branding, support, quotas, consents, maintenance/change-ticket
  and legal-hold controls), Settings & Admin tenant feature flags/demo sample
  data/security health panels, OIDC single sign-on configuration, Policy Git
  sync and CMDB inventory sync panels, LDAP/Active Directory and SAML 2.0 SSO
  configuration panels, external KMS key inventory and external PKI
  configuration/issuance panels, data lifecycle/retention/purge/archive panel
  and shared step-up authentication form, Fleet Health/alerts/quarantine panel,
  Agent Update Rollout panel (channel/rollout/pause/window/target groups/staged
  rings/promotion gates/version inventory), Tenant LLM Configuration panel
  (provider/key/models/budgets/air-gapped/residency/source badge), Migration
  m-of-n approvals panel (policy/queue/filter/vote controls), tenant
  memberships management, guided setup checklist and tenant
  data-encryption-key panel and crypto-exposure graph labels/legend/aria and
  severity badges have component-level translations
  (server-provided check/flag/guide/onboarding step content remains as
  returned by the API).
  Dates, times, relative times, numbers, percentages, currency and short dates
  use locale-aware `Intl` formatters (`ui/src/i18n/format.ts`, `useFormat()`),
  including Persian digits and the Persian calendar. Messages with placeholders
  use `tf(key, vars)` with `{name}` tokens (for example localized action/status
  messages and aria labels). Non-English locale catalogs (`fa`, `zh`, `es`) are
  loaded on demand as separate chunks, keeping the entry bundle within its
  performance budget while preserving English fallback during load. Many
  remaining component strings still fall back to English, so complete
  translation coverage remains in progress. To contribute strings, add matching
  keys to `ui/src/i18n/locales/en.json`, `fa.json`, `zh.json`, `es.json` and
  `ui/src/i18n/types.ts`, use `useFormat()` for dates/numbers and `tf()` for
  messages with placeholders; missing keys fall back to the English/fallback
  string without breaking layout. `ui/tests/i18n-format.spec.ts` covers
  formatter behaviour in all four locales plus localized Overview/coverage
  rendering, Persian RTL and axe checks; `ui/tests/i18n-compliance.spec.ts`
  covers localized Compliance tab surfaces, interpolation and axe checks;
  `ui/tests/i18n-cbom.spec.ts` covers localized CBOM viewer headers, controls,
  pagination and empty states with Persian axe checks;
  `ui/tests/i18n-findings.spec.ts` covers the localized findings toolbar,
  saved-view messages, table headers/pagination and finding drawer across
  `en`/`fa`/`es`/`zh`, RTL and Persian axe checks; `ui/tests/i18n-org.spec.ts`
  covers the localized Organization hierarchy, department form, rollups,
  created-status interpolation, RTL and Persian axe checks;
  `ui/tests/i18n-overview.spec.ts` covers the localized Overview agent status
  cards, rescan status, empty state, agent configuration dialog (labels,
  help text, version/error status with localized numbers, restore status and
  buttons) and crypto graph across locales with Persian axe checks;
  `ui/tests/i18n-timeline.spec.ts` covers the localized finding lifecycle
  timeline drawer, assignment/comments controls, event/status labels and
  Persian axe checks; `ui/tests/i18n-findings.spec.ts` also asserts localized
  remediation recommendations/steps for matched and default rule branches;
  `ui/tests/i18n-fleet-inventory.spec.ts` covers localized Fleet Agent
  Inventory filters/table/bulk actions/detail drawer across locales with
  Persian axe checks; `ui/tests/i18n-admin-panels.spec.ts` covers localized
  Admin feature-flag/demo-data/security-health panel chrome, statuses and
  actions with Persian axe checks; `ui/tests/i18n-admin-setup.spec.ts` covers
  localized Admin setup checklist/tenant data-key panel chrome, statuses,
  rotation confirmation/status/error paths and non-admin notice with Persian
  axe checks; `ui/tests/i18n-tenant-settings.spec.ts` covers localized Tenant
  Settings branding/quota/consent/legal-hold controls, save/error statuses and
  non-admin notice with Persian axe checks; `ui/tests/i18n-memberships-oidc.spec.ts`
  covers localized tenant memberships management and OIDC SSO configuration
  panels, status messages and non-admin notice with Persian axe checks;
  `ui/tests/i18n-admin-integrations.spec.ts` covers localized Policy Git sync
  and CMDB inventory sync panels (forms, status/write-back/count summaries,
  save/sync/delete messages) with Persian axe checks;
  `ui/tests/i18n-ldap-saml.spec.ts` covers localized LDAP/AD and SAML SSO
  configuration panels, sync counts and save/sync/delete messages with Persian
  axe checks; `ui/tests/i18n-kms-pki.spec.ts` covers localized external KMS
  and PKI panels, KMS inventory table, PKI inventory/CSR issuance and
  save/sync/issue/delete flows with Persian axe checks;
  `ui/tests/i18n-admin-lifecycle.spec.ts` covers localized data lifecycle
  retention/purge/legal-hold/archive controls and the shared step-up form with
  Persian axe checks; `ui/tests/i18n-fleet-health.spec.ts` covers localized
  Fleet Health summary/alerts list/quarantine reason, quarantine/release and
  diagnostic bundle statuses with Persian axe checks;
  `ui/tests/i18n-update-policy.spec.ts` covers localized Agent Update Rollout
  inputs/groups/staged-ring controls/version inventory/save state and the
  non-admin notice with Persian axe checks; `ui/tests/i18n-tenant-llm.spec.ts`
  covers localized Tenant LLM Configuration provider/key/models/budgets/
  air-gapped/residency controls, save/remove statuses and non-admin notice with
  Persian axe checks; `ui/tests/i18n-migration-approvals.spec.ts` covers
  localized Migration approvals policy/filter/table/vote controls, statuses and
  non-admin notice with Persian axe checks.
- A header **Contrast** toggle switches between standard and high-contrast
  palettes (`html[data-contrast="high"]`), persists the explicit choice in
  localStorage, and honors `prefers-contrast: more` initially (including live
  system changes until the user saves a preference). High-contrast light and
  dark themes strengthen borders/focus outlines, remove shadow reliance and
  override low-contrast arbitrary palette colors. Severity badges pair
  localized text with distinct shape icons (shield for critical, triangle for
  high, diamond for medium, circle for low, info for informational and below)
  so severity is not conveyed by color alone; `ui/tests/high-contrast.spec.ts`
  covers toggle persistence, system preference precedence and axe
  serious/critical checks in both high-contrast themes.
- Automated `@axe-core/playwright` checks (`ui/tests/accessibility.spec.ts`)
  scan Overview, Fleet Command, Settings & Admin and Compliance in light and
  dark themes and fail on any serious/critical WCAG violation; recent fixes
  removed nested interactive table-row controls, added accessible names for
  filter selects/download buttons, and raised low-contrast badge, dark-theme
  tab and last-seen text colors. `ui/tests/i18n-visual.spec.ts` captures
  per-locale Overview screenshots (`en`, `fa`, `zh`, `es`) as Playwright test
  artifacts and verifies localized labels, direction, PNG dimensions and
  distinct locale output. These checks do not replace a formal external
  WCAG 2.2 AA audit or manual screen-reader review, which remain to be done;
  treat conformance as an ongoing goal rather than a certified state.
- Complex visualizations (crypto-exposure graph, dashboards) have textual
  tables/API alternatives for the same data, but may require additional
  keyboard/screen-reader refinements.
- Documentation is Markdown/HTML with descriptive headings, links and alt text;
  generated images/diagrams may not have full long-descriptions.

## Reporting accessibility issues

Open a public issue with the page/tab, browser/assistive technology, steps to
reproduce and expected behavior. Do not include vulnerability details in a
public issue; use [`SECURITY.md`](../SECURITY.md) for security reports.