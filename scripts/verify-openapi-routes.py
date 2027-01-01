#!/usr/bin/env python3
"""Contract linter: assert every literal HTTP route registered in server.go is
documented in docs/openapi.yaml and every documented path is reachable from a
registered route (subtree handlers cover templated child paths).

Exit code 0 when in sync, 1 with a drift report otherwise.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    print("verify-openapi-routes: PyYAML is required", file=sys.stderr)
    sys.exit(2)


ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "server" / "internal" / "httpapi" / "server.go"
OPENAPI = ROOT / "docs" / "openapi.yaml"


def registered_routes(text: str) -> set[str]:
    routes = set(re.findall(r'mux\.Handle(?:Func)?\(\s*"(/(?:api|metrics|scim)[^"]*)"', text))
    return routes


def route_documented(route: str, paths: set[str]) -> bool:
    if route.endswith("/"):
        return any(p.startswith(route) for p in paths) or route[:-1] in paths
    return route in paths


def path_has_route(path: str, routes: set[str]) -> bool:
    return path in routes or any(r.endswith("/") and path.startswith(r) for r in routes)


def main() -> int:
    routes = registered_routes(SERVER.read_text(encoding="utf-8"))
    doc = yaml.safe_load(OPENAPI.read_text(encoding="utf-8"))
    paths = set(doc.get("paths", {}).keys())

    missing_in_openapi = sorted(r for r in routes if not route_documented(r, paths))
    unmatched_openapi = sorted(p for p in paths if not path_has_route(p, routes))

    method_errors: list[str] = []
    for p, spec in doc.get("paths", {}).items():
        ops = [m for m in ("get", "post", "put", "delete", "patch") if m in spec]
        if not ops:
            method_errors.append(f"{p}: no HTTP method operation documented")
        for m in ops:
            if "responses" not in spec[m]:
                method_errors.append(f"{p} {m.upper()}: missing responses")

    if missing_in_openapi or unmatched_openapi or method_errors:
        if missing_in_openapi:
            print("Routes registered in server.go but missing from docs/openapi.yaml:")
            for r in missing_in_openapi:
                print(f"  {r}")
        if unmatched_openapi:
            print("OpenAPI paths with no matching registered route/handler prefix:")
            for p in unmatched_openapi:
                print(f"  {p}")
        if method_errors:
            print("OpenAPI operation errors:")
            for e in method_errors:
                print(f"  {e}")
        return 1

    print(f"verify-openapi-routes: OK ({len(routes)} route literals, {len(paths)} documented paths)")
    return 0


if __name__ == "__main__":
    sys.exit(main())