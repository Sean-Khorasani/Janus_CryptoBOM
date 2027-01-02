#!/usr/bin/env python3
"""Validate the static Janus CryptoBOM website (links, assets, metadata, feeds)."""
from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
SITE = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "website"
BASE_URL = "https://sean-khorasani.github.io/Janus_CryptoBOM/"
errors: list[str] = []
checks = 0


def check(condition: bool, message: str) -> None:
    global checks
    checks += 1
    if not condition:
        errors.append(message)


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: set[str] = set()
        self.refs: list[tuple[str, str, str]] = []  # (attr, value, tag)
        self.meta: dict[str, str] = {}
        self.links: list[dict[str, str]] = []
        self.imgs: list[dict[str, str]] = []
        self.title_parts: list[str] = []
        self.in_title = False
        self.lang: str | None = None
        self.h1_count = 0
        self.tags: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        data = {k.lower(): (v or "") for k, v in attrs}
        if tag == "html":
            self.lang = data.get("lang")
        if "id" in data:
            self.ids.add(data["id"])
        if tag == "title":
            self.in_title = True
        if tag == "meta":
            if "charset" in data:
                self.meta["charset"] = data["charset"]
            key = data.get("name") or data.get("property")
            if key:
                self.meta[key.lower()] = data.get("content", "")
        if tag == "link":
            self.links.append(data)
        if tag == "img":
            self.imgs.append(data)
        if tag == "h1":
            self.h1_count += 1
        for attr in ("href", "src", "action"):
            if attr in data and data[attr]:
                self.refs.append((attr, data[attr], tag))

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)


def local_ref_exists(source: Path, raw_ref: str, root: Path) -> tuple[bool, Path | None, str]:
    if raw_ref.startswith(("http://", "https://", "mailto:", "tel:", "data:", "javascript:")):
        return True, None, ""
    parts = urlsplit(raw_ref)
    if parts.scheme:
        return True, None, ""
    path_part = unquote(parts.path)
    fragment = unquote(parts.fragment)
    if not path_part:
        if fragment and fragment != "main":
            ok = False  # validated by caller against page ids
            return ok, source, fragment
        return True, source, fragment
    candidate = (root / path_part.lstrip("/")) if path_part.startswith("/") else (source.parent / path_part)
    candidate = candidate.resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError:
        return False, candidate, ""
    if candidate.is_dir():
        candidate = candidate / "index.html"
    if not candidate.exists():
        return False, candidate, fragment
    return True, candidate, fragment


def collect_parsed(paths: list[Path]) -> dict[Path, PageParser]:
    parsed: dict[Path, PageParser] = {}
    for path in paths:
        parser = PageParser()
        parser.feed(path.read_text(encoding="utf-8"))
        parser.close()
        parsed[path.resolve()] = parser
    return parsed


def main() -> int:
    check(SITE.is_dir(), f"site directory missing: {SITE}")
    if not SITE.is_dir():
        return report()

    html_files = sorted(p for p in SITE.rglob("*.html") if p.is_file())
    check(len(html_files) >= 5, "expected at least five site pages")
    parsed = collect_parsed(html_files)
    all_html_ids = {p: parser.ids for p, parser in parsed.items()}

    for path, parser in parsed.items():
        rel = path.relative_to(SITE).as_posix()
        text = path.read_text(encoding="utf-8")
        check(parser.lang == "en", f"{rel}: missing html lang=en")
        title = "".join(parser.title_parts).strip()
        check(bool(title), f"{rel}: empty title")
        check(parser.h1_count == 1, f"{rel}: expected exactly one h1 (found {parser.h1_count})")
        check("charset" in parser.meta and parser.meta["charset"].lower() == "utf-8", f"{rel}: missing charset")
        check("viewport" in parser.meta, f"{rel}: missing viewport")
        if rel != "404.html":
            for key in ("description", "og:title", "og:description", "og:image", "og:url", "twitter:card", "twitter:title", "twitter:description", "twitter:image"):
                check(bool(parser.meta.get(key)), f"{rel}: missing meta {key}")
            canon = [link for link in parser.links if link.get("rel") == "canonical"]
            check(bool(canon), f"{rel}: missing canonical link")
        for img in parser.imgs:
            check("alt" in img, f"{rel}: img missing alt attribute ({img.get('src', '')})")
        for attr, value, tag in parser.refs:
            ok, target, fragment = local_ref_exists(path, value, SITE)
            check(ok, f"{rel}: broken {tag}[{attr}]={value}")
            if ok and target is not None and fragment and target.suffix == ".html":
                target_resolved = target.resolve()
                if target_resolved == path and fragment in ("main",):
                    continue
                target_ids = all_html_ids.get(target_resolved, set())
                check(fragment in target_ids, f"{rel}: missing fragment #{fragment} in {target.name} ({value})")
        # No secrets / machine paths / current version strings in public site files.
        for pattern in (r"[A-Za-z]:\\\\Users\\\\", r"/mnt/[a-z]/", r"/home/[^/\s]+/", r"TODO"):
            check(re.search(pattern, text) is None, f"{rel}: contains forbidden pattern {pattern}")
        check("janus-cbom/janus" not in text, f"{rel}: contains wrong repository URL")

    # Non-HTML text assets: basic leak/version guard.
    version_env = (ROOT / "VERSION.env").read_text(encoding="utf-8") if (ROOT / "VERSION.env").exists() else ""
    match = re.search(r"JANUS_VERSION\s*=\s*([0-9]+\.[0-9]+\.[0-9]+)", version_env)
    current_version = match.group(1) if match else ""
    for path in sorted(SITE.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".css", ".js", ".txt", ".xml", ".json", ".svg", ".webmanifest"}:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        rel = path.relative_to(SITE).as_posix()
        for pattern in (r"[A-Za-z]:\\\\Users\\\\", r"/mnt/[a-z]/", r"/home/[^/\s]+/"):
            check(re.search(pattern, text) is None, f"{rel}: contains forbidden local path pattern")
        if current_version:
            check(current_version not in text, f"{rel}: hardcodes current version {current_version}")

    # CSS url() targets.
    css_path = SITE / "assets" / "site.css"
    check(css_path.is_file(), "assets/site.css missing")
    if css_path.is_file():
        css = css_path.read_text(encoding="utf-8")
        for url in re.findall(r"url\(([^)]+)\)", css):
            raw = url.strip().strip("\"'")
            if not raw or raw.startswith(("data:", "http://", "https://", "#")):
                continue
            target = (css_path.parent / raw).resolve()
            check(target.exists(), f"site.css: missing url({raw})")

    required_assets = [
        "assets/site.css", "assets/site.js", "favicon.ico", "favicon.svg", "apple-touch-icon.png",
        "site.webmanifest", "robots.txt", "sitemap.xml",
        "assets/img/logo-mark.svg", "assets/img/logo-mark-transparent.svg",
        "assets/img/logo-wordmark.svg", "assets/img/logo-wordmark-dark.svg",
        "assets/img/icon-512.png", "assets/img/icon-192.png", "assets/img/icon-64.png",
        "assets/img/icon-32.png", "assets/img/icon-16.png", "assets/img/favicon-32.png",
        "assets/img/social-preview.png", "assets/img/readme-banner.png", "assets/img/hero-gate.webp",
        "assets/img/screenshots/dashboard-overview-dark.png",
        "assets/img/screenshots/dashboard-cbom-dark.png",
        "assets/img/screenshots/dashboard-llm-dark.png",
        "assets/img/screenshots/crypto-graph-dark.png",
        "assets/diagrams/system-architecture.svg", "assets/diagrams/data-flow.svg",
        "assets/diagrams/trust-boundaries.svg", "assets/diagrams/discovery-coverage.svg",
        "assets/diagrams/migration-sequence.svg",
        "assets/diagrams/case-study-fleet-migration.svg",
        "assets/diagrams/case-study-crisis-response.svg",
        "assets/diagrams/case-study-ci-gate.svg",
    ]
    for rel in required_assets:
        check((SITE / rel).is_file(), f"missing required asset: {rel}")

    # Social preview size recommendation (<1 MB for GitHub upload).
    social = SITE / "assets" / "img" / "social-preview.png"
    if social.is_file():
        check(social.stat().st_size < 1_000_000, "social-preview.png exceeds GitHub 1 MB upload limit")
    readme_banner = SITE / "assets" / "img" / "readme-banner.png"
    if readme_banner.is_file():
        check(readme_banner.stat().st_size < 1_500_000, "readme-banner.png is unexpectedly large")

    # Manifest
    manifest_path = SITE / "site.webmanifest"
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            check(manifest.get("name") == "Janus CryptoBOM", "manifest: unexpected name")
            check(bool(manifest.get("icons")), "manifest: missing icons")
            for icon in manifest.get("icons", []):
                icon_path = (SITE / icon.get("src", "")).resolve()
                check(icon_path.is_file(), f"manifest: missing icon {icon.get('src')}")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"site.webmanifest: invalid JSON: {exc}")

    # Sitemap + robots
    sitemap_path = SITE / "sitemap.xml"
    if sitemap_path.is_file():
        try:
            tree = ET.parse(sitemap_path)
            ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
            locs = [el.text or "" for el in tree.getroot().findall("sm:url/sm:loc", ns)]
            check(len(locs) >= 5, "sitemap: expected at least five URLs")
            for loc in locs:
                check(loc.startswith(BASE_URL), f"sitemap: URL outside base: {loc}")
                rel = loc[len(BASE_URL):] or "index.html"
                check((SITE / rel).is_file(), f"sitemap: path missing: {rel}")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"sitemap.xml: parse failed: {exc}")
    robots = SITE / "robots.txt"
    if robots.is_file():
        check("Sitemap: " + BASE_URL + "sitemap.xml" in robots.read_text(encoding="utf-8"), "robots.txt missing sitemap URL")

    return report()


def report() -> int:
    if errors:
        print(f"verify-site: FAILED ({len(errors)} error(s), {checks} checks)", file=sys.stderr)
        for error in errors:
            print(f" - {error}", file=sys.stderr)
        return 1
    print(f"verify-site: OK ({checks} checks)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
