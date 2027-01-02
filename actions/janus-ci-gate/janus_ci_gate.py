#!/usr/bin/env python3
"""Janus CryptoBOM CI gate runner for GitHub Actions.

Two gate modes are supported by the composite action wrapping this script:

- ``scan`` mode is implemented in ``action.yml`` via ``scripts/janus-ci.sh``
  (local janus-agent scan producing SARIF, coverage JSON and CycloneDX CBOM).
- ``api`` mode (this script) checks a running Janus server: ``/api/health`` must
  report ``ok``, the count of open findings at or above the configured
  severity must be zero, and ``readiness_score`` must meet the optional minimum.

Only the Python 3 standard library is used. The script can also be run
standalone in CI pipelines outside GitHub Actions.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

SEVERITY_BY_NAME = {
    "any": 1,
    "info": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}


class GateError(Exception):
    pass


def normalize_base_url(raw: str) -> str:
    url = (raw or "").strip().rstrip("/")
    if not url:
        raise GateError("url is required (JANUS_URL or --url)")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise GateError("url must be an http:// or https:// URL")
    path = parsed.path.rstrip("/")
    if path.endswith("/api/v1") or path.endswith("/api"):
        return url
    return url + "/api"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GateClient:
    def __init__(self, base_url: str, token: Optional[str] = None, timeout: int = 30):
        self.base_url = normalize_base_url(base_url)
        self.token = (token or "").strip() or None
        self.timeout = max(1, int(timeout or 30))
        self.opener = urllib.request.build_opener(_NoRedirect)

    def get(self, path: str, query: Optional[Dict[str, Any]] = None) -> Tuple[int, Dict[str, str], bytes]:
        url = self.base_url + path
        if query:
            url += "?" + urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
        headers = {"Accept": "application/json", "User-Agent": "janus-ci-gate"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                return response.getcode(), {k.lower(): v for k, v in response.headers.items()}, response.read()
        except urllib.error.HTTPError as exc:
            body = exc.read() if exc.fp is not None else b""
            return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, body
        except urllib.error.URLError as exc:
            raise GateError(f"request to {path} failed: {exc.reason}") from exc
        except OSError as exc:
            raise GateError(f"request to {path} failed: {exc}") from exc


def _decode_json(body: bytes, path: str) -> Dict[str, Any]:
    try:
        payload = json.loads(body.decode("utf-8") if body else "{}")
    except ValueError as exc:
        raise GateError(f"{path} returned invalid JSON") from exc
    if not isinstance(payload, dict):
        raise GateError(f"{path} did not return a JSON object")
    return payload


def _error_message(body: bytes) -> str:
    try:
        payload = json.loads(body.decode("utf-8"))
        if isinstance(payload, dict) and payload.get("error"):
            return str(payload["error"])
    except ValueError:
        pass
    text = body.decode("utf-8", errors="replace").strip()
    return text[:300] if text else "no error body"


def evaluate_gate(
    base_url: str,
    token: Optional[str],
    severity: str,
    min_readiness: int,
    timeout: int = 30,
) -> Dict[str, Any]:
    """Run health/overview/findings checks and return the gate report."""
    normalized_severity = (severity or "critical").strip().lower()
    if normalized_severity not in SEVERITY_BY_NAME:
        raise GateError(f"severity must be one of {', '.join(SEVERITY_BY_NAME)}")
    severity_value = SEVERITY_BY_NAME[normalized_severity]
    client = GateClient(base_url, token, timeout)
    checks: List[Dict[str, Any]] = []
    report: Dict[str, Any] = {
        "url": client.base_url,
        "severity": normalized_severity,
        "severity_gte": severity_value,
        "min_readiness": min_readiness,
        "checks": checks,
        "passed": True,
    }

    status, _, body = client.get("/health")
    if status != 200:
        raise GateError(f"health check failed with HTTP {status}: {_error_message(body)}")
    health = _decode_json(body, "/health")
    health_ok = health.get("status") == "ok"
    checks.append({"name": "health", "ok": health_ok, "detail": f"status={health.get('status')}"})
    if not health_ok:
        report["passed"] = False
        report["error"] = f"health status is {health.get('status')!r}, expected 'ok'"

    status, _, body = client.get("/overview")
    if status != 200:
        raise GateError(f"overview failed with HTTP {status}: {_error_message(body)}")
    overview = _decode_json(body, "/overview")
    score = overview.get("readiness_score")
    if not isinstance(score, (int, float)):
        raise GateError("overview response is missing numeric readiness_score")
    readiness_ok = min_readiness < 0 or score >= min_readiness
    checks.append({
        "name": "readiness",
        "ok": readiness_ok,
        "detail": f"readiness_score={score}",
        "threshold": min_readiness,
    })
    if not readiness_ok:
        report["passed"] = False
        report["error"] = f"readiness_score {score} is below minimum {min_readiness}"
    report["readiness_score"] = score
    report["findings"] = overview.get("findings")
    report["critical_findings"] = overview.get("critical_findings")
    report["high_findings"] = overview.get("high_findings")

    status, headers, body = client.get("/findings", {
        "status": "open",
        "severity_gte": severity_value,
        "limit": 1,
    })
    if status != 200:
        raise GateError(f"findings query failed with HTTP {status}: {_error_message(body)}")
    raw_total = headers.get("x-total-count")
    if raw_total is not None and raw_total.strip() != "":
        try:
            open_count = int(raw_total)
        except ValueError as exc:
            raise GateError(f"invalid X-Total-Count header: {raw_total!r}") from exc
    else:
        items = json.loads(body.decode("utf-8") or "[]") if body else []
        if not isinstance(items, list):
            raise GateError("findings response was not a JSON array and X-Total-Count was missing")
        open_count = len(items)
    findings_ok = open_count == 0
    checks.append({
        "name": "open_findings",
        "ok": findings_ok,
        "detail": f"{open_count} open finding(s) at or above severity {normalized_severity}",
        "count": open_count,
    })
    if not findings_ok:
        report["passed"] = False
        if not report.get("error"):
            report["error"] = f"{open_count} open finding(s) at or above severity {normalized_severity}"
    report["open_findings_count"] = open_count
    return report


def format_summary(report: Dict[str, Any]) -> str:
    lines = [
        "## Janus CryptoBOM CI Gate",
        "",
        f"- Result: **{'PASS' if report.get('passed') else 'FAIL'}**",
        f"- Server: `{report.get('url', '')}`",
        f"- Severity threshold: `{report.get('severity')}` (>= {report.get('severity_gte')})",
        f"- Readiness score: `{report.get('readiness_score', 'n/a')}` (minimum {report.get('min_readiness')})",
        f"- Open findings at/above threshold: `{report.get('open_findings_count', 'n/a')}`",
        "",
        "| Check | Result | Detail |",
        "|---|---|---|",
    ]
    for check in report.get("checks", []):
        lines.append(f"| {check.get('name')} | {'pass' if check.get('ok') else 'fail'} | {check.get('detail', '')} |")
    if report.get("error"):
        lines.extend(["", f"Failure: {report['error']}"])
    return "\n".join(lines) + "\n"


def parse_bool(value: Any, default: bool = True) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off", ""):
        return False
    return default


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Gate CI on Janus CryptoBOM posture")
    parser.add_argument("--url", default=None, help="Janus server URL (defaults to JANUS_URL)")
    parser.add_argument("--token", default=None, help="Bearer token (defaults to JANUS_TOKEN)")
    parser.add_argument("--severity", default="critical", help="any|info|low|medium|high|critical")
    parser.add_argument("--min-readiness", type=int, default=-1, help="Minimum readiness_score (-1 disables)")
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--summary", default="true", help="Write markdown summary (true/false)")
    parser.add_argument("--github-output", default=None, help="Path to GITHUB_OUTPUT file")
    parser.add_argument("--github-summary", default=None, help="Path to GITHUB_STEP_SUMMARY file")
    parser.add_argument("--json-output", default=None, help="Optional path for the JSON gate report")
    parser.add_argument("--quiet", action="store_true")
    return parser


def main(argv: Optional[List[str]] = None, env: Optional[Dict[str, str]] = None) -> int:
    env = os.environ if env is None else env
    args = build_parser().parse_args(argv)
    url = args.url or env.get("JANUS_URL", "")
    token = args.token or env.get("JANUS_TOKEN", "")
    try:
        report = evaluate_gate(url, token, args.severity, args.min_readiness, args.timeout)
    except GateError as exc:
        report = {
            "url": url,
            "severity": args.severity,
            "passed": False,
            "error": str(exc),
            "checks": [],
        }
    summary_enabled = parse_bool(args.summary, True)
    summary_text = format_summary(report)
    if not args.quiet:
        print(summary_text)
    if summary_enabled:
        summary_path = args.github_summary or env.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            try:
                with open(summary_path, "a", encoding="utf-8") as handle:
                    handle.write(summary_text)
            except OSError as exc:
                print(f"warning: could not write step summary: {exc}", file=sys.stderr)
    if args.json_output:
        try:
            with open(args.json_output, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2, sort_keys=True)
                handle.write("\n")
        except OSError as exc:
            print(f"warning: could not write JSON report: {exc}", file=sys.stderr)
    output_path = args.github_output or env.get("GITHUB_OUTPUT")
    if output_path:
        try:
            with open(output_path, "a", encoding="utf-8") as handle:
                handle.write(f"findings-count={report.get('open_findings_count', '')}\n")
                handle.write(f"readiness-score={report.get('readiness_score', '')}\n")
                handle.write(f"passed={'true' if report.get('passed') else 'false'}\n")
        except OSError as exc:
            print(f"warning: could not write GITHUB_OUTPUT: {exc}", file=sys.stderr)
    return 0 if report.get("passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
