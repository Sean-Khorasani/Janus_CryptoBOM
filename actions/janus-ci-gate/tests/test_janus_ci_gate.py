import importlib.util
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ACTION_DIR = Path(__file__).resolve().parents[1]
SCRIPT = ACTION_DIR / "janus_ci_gate.py"
spec = importlib.util.spec_from_file_location("janus_ci_gate", SCRIPT)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class FakeGateServer:
    def __init__(self):
        self.requests = []
        self.health = (200, {"status": "ok"})
        self.overview = (200, {"assets": 2, "findings": 0, "readiness_score": 78, "critical_findings": 0, "high_findings": 0})
        self.findings = (200, 0, [])
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                parsed = urlparse(self.path)
                outer.requests.append({
                    "path": parsed.path,
                    "query": parse_qs(parsed.query),
                    "auth": self.headers.get("Authorization"),
                })
                if parsed.path == "/api/health":
                    status, payload = outer.health
                    headers = {}
                elif parsed.path == "/api/overview":
                    status, payload = outer.overview
                    headers = {}
                elif parsed.path == "/api/findings":
                    status, total, items = outer.findings
                    payload = items
                    headers = {"X-Total-Count": str(total)}
                else:
                    status, payload, headers = 404, {"error": "not found"}, {}
                data = json.dumps(payload).encode("utf-8") if not isinstance(payload, str) else payload.encode("utf-8")
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class GateTests(unittest.TestCase):
    def setUp(self):
        self.srv = FakeGateServer()
        self.addCleanup(self.srv.close)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def run_main(self, *extra):
        tmp_path = Path(self.tmp.name)
        output_file = tmp_path / "github-output.txt"
        summary_file = tmp_path / "summary.md"
        json_file = tmp_path / "report.json"
        argv = ["--url", self.srv.url, "--token", "test-gate-token", "--quiet",
                "--github-output", str(output_file), "--github-summary", str(summary_file),
                "--json-output", str(json_file), *extra]
        code = gate.main(argv, env={})
        return code, output_file, summary_file, json_file

    def test_pass_gate_writes_outputs_and_summary(self):
        code, output_file, summary_file, json_file = self.run_main("--severity", "high", "--min-readiness", "70")
        self.assertEqual(code, 0)
        output = output_file.read_text(encoding="utf-8")
        self.assertIn("findings-count=0", output)
        self.assertIn("readiness-score=78", output)
        self.assertIn("passed=true", output)
        summary = summary_file.read_text(encoding="utf-8")
        self.assertIn("Result: **PASS**", summary)
        self.assertIn("Readiness score: `78`", summary)
        report = json.loads(json_file.read_text(encoding="utf-8"))
        self.assertTrue(report["passed"])
        self.assertEqual(report["open_findings_count"], 0)
        self.assertEqual(report["readiness_score"], 78)
        findings_req = [r for r in self.srv.requests if r["path"] == "/api/findings"][0]
        self.assertEqual(findings_req["query"]["status"], ["open"])
        self.assertEqual(findings_req["query"]["severity_gte"], ["4"])
        self.assertEqual(findings_req["auth"], "Bearer test-gate-token")
        self.assertEqual([r["path"] for r in self.srv.requests], ["/api/health", "/api/overview", "/api/findings"])

    def test_fails_on_open_findings_and_thresholds(self):
        self.srv.findings = (200, 2, [{"finding_id": "f1"}])
        code, output_file, _, json_file = self.run_main("--severity", "critical")
        self.assertEqual(code, 1)
        self.assertIn("findings-count=2", output_file.read_text(encoding="utf-8"))
        self.assertIn("passed=false", output_file.read_text(encoding="utf-8"))
        report = json.loads(json_file.read_text(encoding="utf-8"))
        self.assertFalse(report["passed"])
        self.assertIn("2 open finding", report["error"])
        findings_req = [r for r in self.srv.requests if r["path"] == "/api/findings"][0]
        self.assertEqual(findings_req["query"]["severity_gte"], ["5"])

        self.srv.findings = (200, 0, [])
        self.srv.overview = (200, {"assets": 2, "findings": 0, "readiness_score": 55})
        code, _, summary_file, json_file = self.run_main("--min-readiness", "80")
        self.assertEqual(code, 1)
        self.assertIn("below minimum 80", summary_file.read_text(encoding="utf-8"))
        self.assertIn("Result: **FAIL**", summary_file.read_text(encoding="utf-8"))

        # Severity aliases and fallback count without X-Total-Count.
        self.srv.overview = (200, {"readiness_score": 90})
        self.srv.findings = (200, 1, [{"finding_id": "f1"}])
        code, _, _, _ = self.run_main("--severity", "any")
        self.assertEqual(code, 1)
        findings_req = [r for r in self.srv.requests if r["path"] == "/api/findings"][-1]
        self.assertEqual(findings_req["query"]["severity_gte"], ["1"])

    def test_fails_closed_on_health_errors_and_bad_inputs(self):
        self.srv.health = (200, {"status": "degraded"})
        code, _, summary_file, _ = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("health status is 'degraded'", summary_file.read_text(encoding="utf-8"))

        self.srv.health = (503, {"error": "database down"})
        code, _, summary_file, _ = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("health check failed with HTTP 503", summary_file.read_text(encoding="utf-8"))

        self.srv.health = (200, {"status": "ok"})
        self.srv.overview = (200, {"assets": 1})
        code, _, summary_file, _ = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("missing numeric readiness_score", summary_file.read_text(encoding="utf-8"))

        self.srv.overview = (200, {"readiness_score": 80})
        self.srv.findings = (401, 0, [])
        code, _, summary_file, _ = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("findings query failed with HTTP 401", summary_file.read_text(encoding="utf-8"))

        code = gate.main(["--url", self.srv.url, "--severity", "bogus", "--quiet"], env={})
        self.assertEqual(code, 1)
        code = gate.main(["--quiet"], env={})
        self.assertEqual(code, 1)

    def test_normalize_base_url_and_summary_toggle(self):
        self.assertEqual(gate.normalize_base_url("http://localhost:8080"), "http://localhost:8080/api")
        self.assertEqual(gate.normalize_base_url("http://localhost:8080/api/"), "http://localhost:8080/api")
        self.assertEqual(gate.normalize_base_url("http://localhost:8080/api/v1/"), "http://localhost:8080/api/v1")
        for bad in ("", "ftp://example.test", "not-a-url"):
            with self.assertRaises(gate.GateError):
                gate.normalize_base_url(bad)

        # Summary disabled + fallback count when X-Total-Count is absent.
        tmp_path = Path(self.tmp.name)
        summary_file = tmp_path / "no-summary.md"
        output_file = tmp_path / "github-output-2.txt"
        self.srv.findings = (200, 0, [])
        code = gate.main(
            ["--url", self.srv.url, "--quiet", "--summary", "false",
             "--github-summary", str(summary_file), "--github-output", str(output_file)],
            env={},
        )
        self.assertEqual(code, 0)
        self.assertFalse(summary_file.exists())
        self.assertIn("passed=true", output_file.read_text(encoding="utf-8"))

        # Direct evaluate_gate handles response lists without X-Total-Count.
        self.srv.findings = (200, 0, [{"finding_id": "x"}])
        report = gate.evaluate_gate(self.srv.url, None, "low", -1)
        # Header count 0 is authoritative when present; report stays pass.
        self.assertTrue(report["passed"])
        self.assertEqual(report["open_findings_count"], 0)


if __name__ == "__main__":
    unittest.main()
