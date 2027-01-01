#!/usr/bin/env python3
"""Check Go package statement coverage against critical-package floors.

Usage: check-coverage.py <coverage-stdout.txt> <coverage.out>
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

FLOORS = {
    "agentauth": 90,
    "agility": 90,
    "config": 55,
    "httpapi": 50,
    "llm": 60,
    "metrics": 85,
    "netguard": 75,
    "notify": 70,
    "oidc": 70,
    "orchestrator": 70,
    "policy": 40,
    "readiness": 85,
    "sandbox": 90,
    "scanconfig": 90,
    "totp": 90,
    "waveplan": 85,
}
TOTAL_FLOOR = 40.0

PKG_RE = re.compile(r"github\.com/janus-cbom/janus/server/internal/([a-z0-9_]+)\s.*coverage:\s*([0-9.]+)%")


def total_from_profile(path: Path) -> float:
    stmts = covered = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("mode:"):
            continue
        parts = line.rsplit(" ", 2)
        if len(parts) != 3:
            continue
        try:
            n = int(parts[1])
            count = int(parts[2])
        except ValueError:
            continue
        stmts += n
        if count > 0:
            covered += n
    return 100.0 * covered / stmts if stmts else 0.0


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: check-coverage.py <stdout.txt> <coverage.out>", file=sys.stderr)
        return 2
    stdout_path = Path(sys.argv[1])
    profile_path = Path(sys.argv[2])
    found: dict[str, float] = {}
    for line in stdout_path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = PKG_RE.search(line)
        if m:
            found[m.group(1)] = float(m.group(2))
    errors = []
    for pkg, floor in FLOORS.items():
        if pkg not in found:
            errors.append(f"no coverage result for internal/{pkg}")
            continue
        if found[pkg] < floor:
            errors.append(f"internal/{pkg}: {found[pkg]:.1f}% < floor {floor}%")
    total = total_from_profile(profile_path)
    if total < TOTAL_FLOOR:
        errors.append(f"total coverage {total:.1f}% < floor {TOTAL_FLOOR:.0f}%")
    if errors:
        print("coverage check failed:", file=sys.stderr)
        for e in errors:
            print("  " + e, file=sys.stderr)
        return 1
    print(f"coverage check: OK (total {total:.1f}%, {len(FLOORS)} package floors)")
    return 0


if __name__ == "__main__":
    sys.exit(main())