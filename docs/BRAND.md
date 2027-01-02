# Brand & Visual System

Janus CryptoBOM's public visual identity is designed to be clear, technical and
honest: dark emerald-ink surfaces, luminous emerald/cyan accents, caution amber
for gates and opt-in actions, and readable diagrams that label uncertainty and
maturity rather than hiding it.

Press and download page: [project website — press kit](../website/press.html).

## Logo and mark

The mark combines a hexagonal lattice / vault outline with a gateway keyhole —
representing cryptographic inventory and safe transition across algorithms.

| Asset | Path | Use |
|---|---|---|
| Badge mark (SVG) | [`images/brand/logo-mark.svg`](images/brand/logo-mark.svg) | App icon, navigation, dark or light backgrounds |
| Transparent glyph (SVG) | [`images/brand/logo-mark-transparent.svg`](images/brand/logo-mark-transparent.svg) | Place on supplied dark tiles or custom layouts |
| Wordmark dark (SVG) | [`images/brand/logo-wordmark-dark.svg`](images/brand/logo-wordmark-dark.svg) | Dark backgrounds |
| Wordmark light (SVG) | [`images/brand/logo-wordmark.svg`](images/brand/logo-wordmark.svg) | Light backgrounds |
| App icons | `images/brand/icon-{16,32,64,192,512}.png` | App/touch/favicons |
| Apple touch icon | `images/brand/apple-touch-icon.png` | Apple home-screen icon (180px) |
| Favicon | `images/brand/favicon.ico` | Browser tabs (16/32/48/64) |

**Usage**

- Keep clear space around the mark at least the width of the keyhole circle.
- Use the supplied lockups; do not stretch, rotate, add effects or recolor the
  mark outside the palette below.
- Write **Janus CryptoBOM** (two words, CamelCase "CryptoBOM") on first mention.
- Do not imply certification, endorsement, audit attestation or production
  readiness beyond the maturity labels documented in
  [`GUIDE.md`](GUIDE.md), [`SUPPORT.md`](../SUPPORT.md) and
  [`SECURITY.md`](../SECURITY.md).
- Trademark usage rules are in [`TRADEMARKS.md`](../TRADEMARKS.md).

## Colour palette

| Role | Hex | Notes |
|---|---|---|
| Ink background | `#07130f` | Primary dark surface |
| Panel | `#0c2119` | Cards and panels |
| Panel light | `#102a20` | Nested panels and pills |
| Border | `#1c4234` | Subtle separators and card borders |
| Text | `#e8f5ef` | Primary text on dark |
| Muted text | `#a8c2b5` | Secondary copy |
| Emerald | `#34d399` | Primary action / positive / verified |
| Cyan | `#22d3ee` | Discovery, integration and data-flow accents |
| Amber | `#fbbf24` | Caution, gates, opt-in/active paths |
| Red | `#f87171` | Failure, rollback, alert emphasis |
| Blue | `#60a5fa` | Optional edge / identity accents |
| Violet | `#a78bfa` | Audit, evidence and automation accents |

Use text labels alongside colour for status/severity; never rely on colour alone.
Screenshots and product UI use the same emerald/ink language with dark and light
themes and a high-contrast mode.

## Social preview, Open Graph and README banner

| Asset | Path | Dimensions |
|---|---|---|
| Social preview / Open Graph card | [`images/brand/social-preview.png`](images/brand/social-preview.png) | 1280×640 PNG (<1 MB) |
| README banner | [`images/brand/readme-banner.png`](images/brand/readme-banner.png) | 1280×400 PNG |
| Hero artwork | [`images/brand/hero-gate.webp`](images/brand/hero-gate.webp) | 1600×900 WebP |

The static site publishes matching `og:image` / `twitter:image` metadata. GitHub
does not currently expose a REST/GraphQL endpoint to upload a repository social
preview image; upload [`images/brand/social-preview.png`](images/brand/social-preview.png)
once under **Repository Settings → Social preview** after changing it. The same
file is available from the [press page](../website/press.html) with a download
link.

## Diagrams

Architecture and sequence diagrams are generated deterministically by
[`scripts/build_diagrams.py`](../scripts/build_diagrams.py) and duplicated under
`docs/images/diagrams/` and `website/assets/diagrams/`.

| Diagram | Source file | Purpose |
|---|---|---|
| System architecture | `system-architecture.svg` | Layered components and external paths |
| Data flow | `data-flow.svg` | Discovery → CBOM → assess → plan → execute → verify + audit rail |
| Trust boundaries | `trust-boundaries.svg` | External, edge, control plane, data and endpoint zones |
| Discovery coverage | `discovery-coverage.svg` | Modalities and default modes |
| Safe migration sequence | `migration-sequence.svg` | Dry-run → approval → signed execution → verify/rollback |
| Fleet PQC migration scenario | `case-study-fleet-migration.svg` | Illustrative enterprise rollout workflow |
| Crisis containment scenario | `case-study-crisis-response.svg` | Illustrative exposure/containment/case workflow |
| CI guardrail scenario | `case-study-ci-gate.svg` | Illustrative pull-request gate workflow |

**Diagram conventions**

- Dark rounded panel, high-contrast labels; accessible `<title>` and `<desc>`
  plus alt text in Markdown and HTML.
- Solid arrows = request/action; dashed arrows = response/evidence; numbered
  steps on sequence diagrams run top to bottom.
- Amber highlights gates/opt-in/authorization paths; violet highlights
  audit/evidence flows; green/cyan highlight normal data and verified outcomes.
- Diagrams are labelled as illustrative reference workflows where applicable —
  never present them as measured outcomes or customer testimonials.

Regenerate diagrams after code or architecture changes:

```bash
python3 scripts/build_diagrams.py
```

## Rebuilding raster assets

Logo/icons/social preview/banner generation requires Pillow and DejaVu fonts:

```bash
python3 scripts/build_brand_assets.py
python3 scripts/verify_site.py website
```

The generated assets are committed so CI/pages deployment does not require
Pillow.

## Screenshots and demonstrations

- Use realistic **sample** data only; never include real tenant names, keys,
  tokens, customer data or local machine paths.
- Prefer dark dashboard screenshots for the project site; keep the Overview
  view and one or two focused views (CBOM, analysis) as current baseline.
- If screenshots show partially implemented surfaces, describe them as reference
  dashboard views with demonstration data.
- Do not fabricate benchmark numbers, customer logos or testimonials. Measured
  numbers belong in [`BENCHMARKS.md`](BENCHMARKS.md) with hardware, method and raw
  artifacts.

## Writing style

- Lead with what the software does, then state limits and prerequisites.
- Prefer concrete nouns and verbs over superlatives: "signed, reversible
  commands with approval gates" rather than "unhackable".
- Keep maturity language aligned with `GUIDE.md` and `SUPPORT.md`; most
  orchestration and active capabilities remain experimental or prototype.
- Avoid hardcoded current release versions in evergreen pages and docs; derive
  from `VERSION.env` or use `x.y.z`.
