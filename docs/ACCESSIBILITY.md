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
  scan coverage/evidence freshness and severity badges have component-level
  translations. Dates, times, relative times, numbers, percentages, currency
  and short dates use locale-aware `Intl` formatters
  (`ui/src/i18n/format.ts`, `useFormat()`), including Persian digits and the
  Persian calendar. Many remaining component strings still fall back to
  English, so complete translation coverage remains in progress. To contribute
  strings, add matching keys to `ui/src/i18n/locales/en.json`,
  `fa.json`, `zh.json`, `es.json` and `ui/src/i18n/types.ts`, and use
  `useFormat()` for dates/numbers; missing keys fall back to the
  English/fallback string without breaking layout. `ui/tests/i18n-format.spec.ts`
  covers formatter behaviour in all four locales plus localized
  Overview/coverage rendering, Persian RTL and axe checks.
- Automated `@axe-core/playwright` checks (`ui/tests/accessibility.spec.ts`)
  scan Overview, Fleet Command, Settings & Admin and Compliance in light and
  dark themes and fail on any serious/critical WCAG violation; recent fixes
  removed nested interactive table-row controls, added accessible names for
  filter selects/download buttons, and raised low-contrast badge, dark-theme
  tab and last-seen text colors. These checks do not replace a formal external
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