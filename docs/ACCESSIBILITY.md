# Accessibility Statement

Janus CryptoBOM aims to make the dashboard and documentation usable by people
with diverse abilities. The dashboard uses semantic HTML landmarks, labeled
controls, keyboard-operable dialogs/tabs, focus styles, and color contrast
tuned for its light and dark themes. Automated browser scenarios cover core
workflows.

## Current status and known gaps

- The dashboard is **English-only**; localization scaffolding exists, but other
  languages and RTL layouts are not yet supported.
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