# Janus CryptoBOM Website

Static, dependency-free project site deployed to GitHub Pages by
`.github/workflows/pages.yml`. The files in this directory are committed
directly — no Node/Python build is required to publish.

## Local preview

```bash
python3 -m http.server 8000 --directory website
# open http://localhost:8000/
```

Use relative links inside `website/` so the site works at the GitHub Pages
subpath `https://sean-khorasani.github.io/Janus_CryptoBOM/`.

## Validation

```bash
python3 scripts/verify_site.py website
```

The validator checks internal links/anchors, assets, required Open Graph/Twitter
metadata, image alt text, CSS `url()` targets, sitemap/robots/manifest,
social-preview size and public-content guards (no local machine paths, no
hardcoded current release version). It runs in the `Docs, OpenAPI and proto
drift` CI job and in the Pages workflow before upload.

## Structure

| Path | Purpose |
|---|---|
| `index.html` | Landing page: value proposition, lifecycle, data flow, workspace gallery, capabilities, safety, scenarios, quick start |
| `architecture.html` | System architecture, data flow, trust boundaries, discovery coverage, safe migration sequence |
| `scenarios.html` | Illustrative business/operating scenarios with sequence diagrams |
| `docs.html` | Searchable documentation hub with links to canonical repository docs |
| `press.html` | Brand & press kit: logos, icons, palette, downloads, boilerplate, fact sheet |
| `404.html` | Friendly not-found page |
| `assets/site.css` | Responsive dark/light design system, layout, accessibility styles |
| `assets/site.js` | Theme toggle, mobile nav, copy buttons, docs filter, reveal animations |
| `assets/diagrams/` | Shared SVG diagrams (regenerated from `scripts/build_diagrams.py`) |
| `assets/img/` | Brand assets, hero art and reference dashboard screenshots |
| `robots.txt`, `sitemap.xml`, `site.webmanifest` | Pages hosting metadata |

## Regenerating visual assets

```bash
python3 scripts/build_diagrams.py     # SVG architecture + scenario diagrams
python3 scripts/build_brand_assets.py # logos, icons, social preview, README banner (needs Pillow)
python3 scripts/verify_site.py website
```

Generated assets are committed; CI does not regenerate them. The hero artwork
source is `docs/images/brand/hero-gate.webp`, mirrored to
`assets/img/hero-gate.webp`. Screenshots mirror `docs/images/*.png` under
`assets/img/screenshots/`.

See [`docs/BRAND.md`](../docs/BRAND.md) for brand usage and social-preview upload
notes.
