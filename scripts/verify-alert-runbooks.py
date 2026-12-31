#!/usr/bin/env python3
"""Verify every alert in deploy/observability/prometheus-rules.yml has a linked
runbook entry in docs/RUNBOOKS.md, and the alert file parses as valid YAML.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    print("verify-alert-runbooks: PyYAML is required", file=sys.stderr)
    sys.exit(2)

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "deploy" / "observability" / "prometheus-rules.yml"
RUNBOOKS = ROOT / "docs" / "RUNBOOKS.md"


def main() -> int:
    doc = yaml.safe_load(RULES.read_text(encoding="utf-8")) or {}
    alerts = []
    for group in doc.get("groups", []):
        for rule in group.get("rules", []):
            if "alert" in rule:
                alerts.append(rule["alert"])
    runbooks = RUNBOOKS.read_text(encoding="utf-8")
    missing = []
    for alert in alerts:
        if not re.search(r"\b" + re.escape(alert) + r"\b", runbooks):
            missing.append(alert)
    if not alerts:
        print("verify-alert-runbooks: no alerts found", file=sys.stderr)
        return 1
    if missing:
        print("Alerts missing a runbook reference in docs/RUNBOOKS.md:")
        for alert in missing:
            print("  " + alert)
        return 1
    print(f"verify-alert-runbooks: OK ({len(alerts)} alerts linked in RUNBOOKS.md)")
    return 0


if __name__ == "__main__":
    sys.exit(main())