#!/usr/bin/env python3
"""Enforce web asset-size performance budgets for the built dashboard (JT-077).

Checks gzip and raw sizes of the production build under ui/dist against the
thresholds in ui/performance-budget.json and exits non-zero when a budget is
exceeded. This is a deterministic, network-free regression gate for bundle
bloat; it complements (not replaces) browser lab/field metrics such as LCP/INP.

Usage:
    python3 scripts/check-web-budgets.py [--dist ui/dist] [--budget ui/performance-budget.json] [--json]
"""
from __future__ import annotations

import argparse
import gzip
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DIST = ROOT / "ui" / "dist"
DEFAULT_BUDGET = ROOT / "ui" / "performance-budget.json"

METRICS = [
    ("entry_js_gzip_bytes", "Entry JS bundle (gzip)"),
    ("total_js_gzip_bytes", "All JS assets (gzip)"),
    ("total_css_gzip_bytes", "All CSS assets (gzip)"),
    ("total_dist_gzip_bytes", "All dist files (gzip)"),
    ("total_dist_raw_bytes", "All dist files (raw)"),
]


def gzip_size(data: bytes) -> int:
    # mtime=0 keeps the measurement deterministic across runs and platforms.
    return len(gzip.compress(data, compresslevel=9, mtime=0))


def measure(dist: Path) -> dict[str, int]:
    totals = {key: 0 for key, _ in METRICS}
    entry_js: list[int] = []
    any_js: list[int] = []
    if not dist.is_dir():
        raise SystemExit(f"error: dashboard dist directory not found: {dist} (run `npm run build` in ui/)")
    for path in sorted(dist.rglob("*")):
        if not path.is_file():
            continue
        data = path.read_bytes()
        raw_size = len(data)
        gz_size = gzip_size(data)
        totals["total_dist_raw_bytes"] += raw_size
        totals["total_dist_gzip_bytes"] += gz_size
        suffix = path.suffix.lower()
        if suffix == ".js":
            totals["total_js_gzip_bytes"] += gz_size
            rel = path.relative_to(dist).as_posix()
            any_js.append(gz_size)
            if path.name.startswith("index-"):
                entry_js.append(gz_size)
        elif suffix == ".css":
            totals["total_css_gzip_bytes"] += gz_size
    if entry_js:
        totals["entry_js_gzip_bytes"] = sum(entry_js)
    elif any_js:
        totals["entry_js_gzip_bytes"] = max(any_js)
    return totals


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dist", type=Path, default=DEFAULT_DIST)
    parser.add_argument("--budget", type=Path, default=DEFAULT_BUDGET)
    parser.add_argument("--json", action="store_true", help="print machine-readable results")
    args = parser.parse_args()

    if not args.budget.is_file():
        print(f"error: budget file not found: {args.budget}", file=sys.stderr)
        return 2
    try:
        budget = json.loads(args.budget.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"error: could not parse budget file {args.budget}: {exc}", file=sys.stderr)
        return 2

    actual = measure(args.dist)
    results = []
    failed = False
    for key, label in METRICS:
        if key not in budget:
            continue
        limit = int(budget[key])
        value = actual.get(key, 0)
        ok = value <= limit
        if not ok:
            failed = True
        results.append({"metric": key, "label": label, "actual_bytes": value, "budget_bytes": limit, "ok": ok})

    if args.json:
        print(json.dumps({"passed": not failed, "dist": str(args.dist), "results": results}, indent=2))
    else:
        print(f"Web performance budgets ({args.dist}):")
        for row in results:
            status = "PASS" if row["ok"] else "FAIL"
            pct = (row["actual_bytes"] / row["budget_bytes"] * 100) if row["budget_bytes"] > 0 else 0
            print(
                f"  {status} {row['label']:<26} {row['actual_bytes']:>9} / {row['budget_bytes']:<9} bytes ({pct:5.1f}%)"
            )
        if failed:
            print("Web performance budgets exceeded; reduce bundle size or intentionally update ui/performance-budget.json.", file=sys.stderr)
        else:
            print("Web performance budgets OK.")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
