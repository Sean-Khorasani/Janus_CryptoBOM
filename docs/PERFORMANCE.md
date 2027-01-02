# Web performance budgets

The production dashboard build (`ui/dist`) is gated by deterministic gzip/raw
asset-size budgets in [`ui/performance-budget.json`](../ui/performance-budget.json),
checked by [`scripts/check-web-budgets.py`](../scripts/check-web-budgets.py).

## Current budgets

| Metric | Budget | Checked by |
|---|---|---|
| Entry JS bundle (gzip, `assets/index-*.js`) | 255,000 bytes | `entry_js_gzip_bytes` |
| All JS assets (gzip) | 320,000 bytes | `total_js_gzip_bytes` |
| All CSS assets (gzip) | 20,000 bytes | `total_css_gzip_bytes` |
| All dist files (gzip) | 340,000 bytes | `total_dist_gzip_bytes` |
| All dist files (raw) | 1,500,000 bytes | `total_dist_raw_bytes` |

The entry dashboard bundle sits close to its gzip budget for JS (roughly
252 KB) with roughly 12 KB gzip for CSS; non-English locale catalogs (`fa`,
`zh`, `es`) are loaded on demand as separate chunks. The entry JS budget covers
`assets/index-*.js` only, while the all-JS-assets budget covers the locale
chunks as well. The entry JS budget was raised from 245 KB to 255 KB and the
all-JS budget from 265 KB to 285 KB in the same change that completed the
Overview configuration-dialog translations; the all-JS budget was later raised
from 285 KB to 310 KB with the Tenant Settings localization so the four-locale
catalogs for remaining Fleet/Admin/Migrations/Policy/Analytics/Waves/LLM/Cases/
Crisis panels have explicit, reviewed headroom while the entry budget stays
unchanged and the deterministic gates remain reviewed; the all-dist raw budget
was raised from 1.4 MB to 1.5 MB with the LDAP/SAML localization because the
four-locale JSON catalogs also count toward uncompressed dist size. The all-JS
and all-dist gzip budgets were raised from 310 KB/320 KB to 320 KB/340 KB with
the KMS/PKI localization; entry JS remains capped at 255 KB. Keep feature work
code-split rather than consuming this margin without review.

## How it runs

```bash
cd ui && npm run build
python3 scripts/check-web-budgets.py          # table + exit 0/1
python3 scripts/check-web-budgets.py --json   # machine-readable result
```

`make web-budgets` runs the checker against `ui/dist`; it is part of
`make linux-gate` (after `make ui`) and the CI `Dashboard build` job runs it
after `npm run build`. The script fails closed (exit 1) when any metric exceeds
its budget and exit 2 when the dist directory or budget file is missing/invalid.
To intentionally change a budget, update `ui/performance-budget.json` in the
same change with a short rationale.

Budgeting notes:

- Gzip sizes are measured with Python `gzip.compress(level=9, mtime=0)` so
  measurements are deterministic across runs.
- The entry JS metric looks for `assets/index-*.js` (falling back to the largest
  JS asset if the bundler changes naming).
- Budgets are intentionally asset-size gates, not field performance metrics.
  They do not measure LCP/INP, network latency or runtime rendering cost. For
  runtime profiling use the in-product request latency logging and browser
  DevTools Performance panel; adding Lighthouse CI or field RUM remains a
  larger lab/infrastructure item.

## Current large-fleet UX context

Server-side pagination, keyset cursors, fleet table virtualization
(`useVirtualRows`) and global search/saved views keep the dashboard usable with
10,000+ assets. If you add a large table or component, prefer lazy/dynamic
imports so it does not inflate the entry bundle past the gzip budget above.
