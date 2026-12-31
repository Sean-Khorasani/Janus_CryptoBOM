#!/usr/bin/env python3
"""Validate public documentation/contract truthfulness for Janus CryptoBOM.

This is a lightweight gate that catches common drift before release:
- required public legal/security/doc files exist;
- placeholder contacts/URLs or proprietary-license declarations are absent;
- OpenAPI declares the project license and parses as YAML;
- public version declarations agree with VERSION.env (source of truth);
- README/docs do not reference the wrong repository/organization;
- local Markdown links in public docs resolve to files in the repo.

It intentionally does not lint ignored internal planning docs.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
errors = []
checks = 0


def check(condition, message):
    global checks
    checks += 1
    if not condition:
        errors.append(message)


def read(path):
    p = ROOT / path
    check(p.is_file(), f"missing required file: {path}")
    return p.read_text(encoding="utf-8", errors="replace") if p.is_file() else ""


# --- required public files -------------------------------------------------
for path in [
    "LICENSE",
    "NOTICE",
    "README.md",
    "SECURITY.md",
    "SUPPORT.md",
    "VERSION.env",
    "docs/QUICKSTART.md",
    "docs/GUIDE.md",
    "docs/ARCHITECTURE.md",
    "docs/API_REFERENCE.md",
    "docs/openapi.yaml",
]:
    read(path)

# Public documentation roots. Internal planning/analysis directories are excluded
# and must never be referenced from public docs.
PUBLIC_ROOT_FILES = [
    "README.md",
    "SECURITY.md",
    "SUPPORT.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "GOVERNANCE.md",
    "MAINTAINERS.md",
    "CHANGELOG.md",
    "TRADEMARKS.md",
]
INTERNAL_DOC_DIRS = {
    "docs/analysis",
    "docs/funding-opportunities",
    "docs/internal",
    "research",
    "dev",
}
INTERNAL_DOC_NAMES = [
    "IMPLEMENTATION_PLAN.md",
    "TASKS.md",
    "JOURNAL.md",
    "ONBOARDING.md",
]


def collect_public_docs():
    docs = []
    for name in PUBLIC_ROOT_FILES:
        p = ROOT / name
        if p.is_file():
            docs.append(p.relative_to(ROOT).as_posix())
    docs_root = ROOT / "docs"
    if docs_root.is_dir():
        for p in sorted(docs_root.rglob("*.md")):
            rel = p.relative_to(ROOT).as_posix()
            if any(rel == d or rel.startswith(d + "/") for d in INTERNAL_DOC_DIRS):
                continue
            docs.append(rel)
    return docs


# --- placeholder / wrong-org / privacy / internal-leak guard --------------
public_docs = collect_public_docs()
public_text = {path: read(path) for path in public_docs}

local_path_re = re.compile(r"(?:[A-Za-z]:\\Users\\|[A-Za-z]:\\src\\|/mnt/[a-z]/|/home/[^/\s]+/)")
for path, text in public_text.items():
    check("security@janus-cbom.example" not in text, f"{path}: placeholder security email")
    check("janus-cbom/janus" not in text, f"{path}: wrong GitHub repository URL")
    check("TODO" not in re.sub(r"TODO-verify", "", text) or path != "SECURITY.md",
          f"{path}: unresolved maintainer TODO")
    check(not local_path_re.search(text), f"{path}: contains a local machine path")
    for internal_name in INTERNAL_DOC_NAMES:
        check(internal_name not in text, f"{path}: references internal document {internal_name}")
    check("docs/analysis" not in text and "docs/funding-opportunities" not in text,
          f"{path}: references an internal docs directory")

# --- license metadata -----------------------------------------------------
openapi = read("docs/openapi.yaml")
check(re.search(r"license:\s*\n\s+name:\s*Apache-2\.0", openapi) is not None,
      "docs/openapi.yaml: license must be Apache-2.0")
check("Proprietary" not in openapi, "docs/openapi.yaml: proprietary license text remains")
try:
    import yaml  # type: ignore
    try:
        yaml.safe_load(openapi)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"docs/openapi.yaml: YAML parse failed: {exc}")
except ImportError:
    pass

# --- version consistency --------------------------------------------------
version_env = {}
for line in read("VERSION.env").splitlines():
    if "=" in line and not line.lstrip().startswith("#"):
        k, v = line.split("=", 1)
        version_env[k.strip()] = v.strip()

base_version = version_env.get("JANUS_VERSION", "")
check(bool(re.fullmatch(r"\d+\.\d+\.\d+", base_version)),
      f"VERSION.env: invalid JANUS_VERSION {base_version!r}")

cargo = read("agent/Cargo.toml")
m = re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.M)
check(m is not None and m.group(1) == base_version,
      f"agent/Cargo.toml version {m.group(1) if m else None} != VERSION.env {base_version}")

package_json = read("ui/package.json")
m = re.search(r'"version"\s*:\s*"([^"]+)"', package_json)
check(m is not None and m.group(1) == base_version,
      f"ui/package.json version {m.group(1) if m else None} != VERSION.env {base_version}")

version_go = read("server/internal/version/version.go")
m = re.search(r'Version\s*=\s*"([^"]+)"', version_go)
check(m is not None and m.group(1) == base_version,
      f"server version default {m.group(1) if m else None} != VERSION.env {base_version}")

# Generic public docs must not hardcode the current version; CHANGELOG is
# release-specific and allowed to name released versions.
if base_version:
    for path, text in public_text.items():
        if path == "CHANGELOG.md":
            continue
        check(base_version not in text,
              f"{path}: hardcoded current version {base_version} (derive from VERSION.env or use x.y.z)")

# --- local Markdown link existence ---------------------------------------
link_re = re.compile(r"\[[^\]]*\]\((?!https?://|mailto:|#)([^)#\s]+)(?:#[^)]*)?\)")
for path, text in public_text.items():
    target_root = (ROOT / path).parent
    for match in link_re.finditer(text):
        target = match.group(1)
        if target.startswith("/"):
            candidate = ROOT / target.lstrip("/")
        else:
            candidate = (target_root / target).resolve()
        try:
            candidate.relative_to(ROOT.resolve())
        except ValueError:
            errors.append(f"{path}: link escapes repository: {target}")
            continue
        checks += 1
        if not candidate.exists():
            errors.append(f"{path}: broken local link {target}")

# --- report ---------------------------------------------------------------
if errors:
    print(f"verify-claims: FAILED ({len(errors)} error(s), {checks} checks)", file=sys.stderr)
    for err in errors:
        print(f" - {err}", file=sys.stderr)
    sys.exit(1)

print(f"verify-claims: OK ({checks} checks)")