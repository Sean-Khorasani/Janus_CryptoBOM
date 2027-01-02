import itertools
import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import janus_sdk  # noqa: E402
from janus_sdk import (  # noqa: E402
    AuthenticationError,
    ConflictError,
    ForbiddenError,
    JanusClient,
    JanusError,
    NotFoundError,
    PreconditionFailedError,
    RateLimitError,
    ServerError,
    UnprocessableEntityError,
    case_fields,
)


class MockJanusHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _handle(self):
        state = self.server.state
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        record = {
            "method": self.command,
            "path": self.path.split("?")[0],
            "query": self.path.split("?", 1)[1] if "?" in self.path else "",
            "headers": dict(self.headers),
            "body": json.loads(raw.decode("utf-8")) if raw else None,
        }
        state["requests"].append(record)
        status, headers, body = state["handler"](record)
        if body is None:
            body_bytes = b""
        elif isinstance(body, bytes):
            body_bytes = body
        elif isinstance(body, str):
            body_bytes = body.encode("utf-8")
        else:
            body_bytes = json.dumps(body).encode("utf-8")
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        if status != 304:
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body_bytes)))
        self.end_headers()
        if body_bytes and self.command != "HEAD":
            self.wfile.write(body_bytes)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_DELETE = _handle


class ClientTestCase(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), MockJanusHandler)
        self.server.state = {"requests": [], "handler": lambda rec: (200, {}, {})}
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=0.05), daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.sleeps = []

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def client(self, base=None, **kwargs):
        kwargs.setdefault("sleep", self.sleeps.append)
        return JanusClient(base or self.url, **kwargs)


class TestBaseURLAndAuth(ClientTestCase):
    def test_base_url_normalization(self):
        def handler(rec):
            return 200, {}, {"status": "ok", "path": rec["path"]}

        self.server.state["handler"] = handler
        for base, prefix, expected_path in [
            (self.url, None, "/api/health"),
            (self.url + "/", None, "/api/health"),
            (self.url + "/api", None, "/api/health"),
            (self.url + "/api/v1", None, "/api/v1/health"),
            (self.url + "/api/v1", "/api", "/api/health"),
            (self.url, "/api/v1", "/api/v1/health"),
            (self.url, "api/v1/", "/api/v1/health"),
        ]:
            c = self.client(base, api_prefix=prefix)
            out = c.health()
            self.assertEqual(out["path"], expected_path, base)

        for bad in ["", "ftp://example.test", "not-a-url", self.url + "?a=1", self.url + "#f"]:
            with self.assertRaises(ValueError, msg=bad):
                JanusClient(bad)
        with self.assertRaises(ValueError):
            JanusClient(self.url, api_prefix="/")

    def test_login_step_up_and_bearer_header(self):
        def handler(rec):
            if rec["path"] == "/api/auth/login":
                self.assertEqual(rec["body"], {"username": "alice", "password": "pw", "totp_code": "123456"})
                self.assertNotIn("Authorization", rec["headers"])
                return 200, {}, {"token": "jwt-1", "role": "admin"}
            if rec["path"] == "/api/auth/step-up":
                self.assertEqual(rec["headers"].get("Authorization"), "Bearer jwt-1")
                self.assertEqual(rec["body"], {"password": "pw", "code": "654321"})
                return 200, {}, {"step_up_token": "su_tok"}
            self.fail(f"unexpected path {rec['path']}")
            return 404, {}, {}

        self.server.state["handler"] = handler
        c = self.client()
        out = c.login("alice", "pw", totp_code="123456")
        self.assertEqual(out["role"], "admin")
        self.assertEqual(c.token, "jwt-1")
        tok = c.step_up("pw", "654321")
        self.assertEqual(tok, "su_tok")
        self.assertEqual(c.token, "jwt-1", "step-up must not replace session bearer token")
        c.set_token("jn_apptoken")
        self.assertEqual(c.token, "jn_apptoken")
        c.set_token(None)
        self.assertIsNone(c.token)

    def test_redirect_is_refused_without_forwarding_token(self):
        sink_requests = []

        class SinkHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                sink_requests.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        sink = ThreadingHTTPServer(("127.0.0.1", 0), SinkHandler)
        t = threading.Thread(target=lambda: sink.serve_forever(poll_interval=0.05), daemon=True)
        t.start()
        try:
            target = f"http://127.0.0.1:{sink.server_address[1]}/stolen"

            def handler(rec):
                return 302, {"Location": target}, b""

            self.server.state["handler"] = handler
            c = self.client(token="secret-jwt")
            with self.assertRaises(JanusError) as cm:
                c.get_overview()
            self.assertEqual(cm.exception.status, 302)
            self.assertEqual(sink_requests, [], "redirect target must never receive a request")
        finally:
            sink.shutdown()
            sink.server_close()
            t.join(timeout=5)


class TestPaginationAndFindings(ClientTestCase):
    def test_assets_page_and_cursor_iter(self):
        def handler(rec):
            from urllib.parse import parse_qs
            q = parse_qs(rec["query"])
            self.assertEqual(q["os_name"], ["windows"])
            if q.get("cursor", [""])[0] == "":
                return 200, {"X-Total-Count": "3", "X-Next-Cursor": "cur2"}, [{"host_uuid": "h1"}]
            return 200, {"X-Total-Count": "3"}, [{"host_uuid": "h2"}, {"host_uuid": "h3"}]

        self.server.state["handler"] = handler
        c = self.client(token="t")
        page = c.list_assets(limit=1, os_name="windows")
        self.assertEqual(page.total, 3)
        self.assertEqual(len(page), 1)
        self.assertEqual(page[0]["host_uuid"], "h1")
        self.assertEqual(list(page), [{"host_uuid": "h1"}])
        self.assertEqual(page.next_cursor, "cur2")
        all_hosts = [a["host_uuid"] for a in c.iter_assets(page_size=1, os_name="windows")]
        self.assertEqual(all_hosts, ["h1", "h2", "h3"])
        # Early termination from iterator does not fetch extra pages.
        first = list(itertools.islice(c.iter_assets(page_size=1, os_name="windows"), 1))
        self.assertEqual(first, [{"host_uuid": "h1"}])

    def test_iter_assets_non_advancing_cursor_fails(self):
        self.server.state["handler"] = lambda rec: (200, {"X-Next-Cursor": "stuck"}, [{"host_uuid": "h1"}])
        c = self.client()
        with self.assertRaises(JanusError) as cm:
            list(c.iter_assets(page_size=1))
        self.assertIn("non-advancing", cm.exception.message)

    def test_assets_offset_fallback_iter(self):
        all_ids = ["a", "b", "c", "d", "e"]

        def handler(rec):
            from urllib.parse import parse_qs
            q = parse_qs(rec["query"])
            off = int(q.get("offset", ["0"])[0])
            lim = int(q.get("limit", ["2"])[0])
            return 200, {"X-Total-Count": str(len(all_ids))}, [{"host_uuid": x} for x in all_ids[off:off + lim]]

        self.server.state["handler"] = handler
        c = self.client()
        ids = [a["host_uuid"] for a in c.iter_assets(page_size=2)]
        self.assertEqual(ids, all_ids)

    def test_findings_filters_and_status_update(self):
        def handler(rec):
            if rec["path"] == "/api/findings":
                self.assertIn("status=open", rec["query"])
                self.assertIn("severity_gte=3", rec["query"])
                self.assertIn("min_confidence=0.75", rec["query"])
                return 200, {"X-Total-Count": "5"}, [{"finding_id": "f1", "algorithm": "RSA"}]
            if rec["path"] == "/api/findings/f1/status":
                self.assertEqual(rec["method"], "PUT")
                self.assertEqual(rec["body"], {"status": "remediated"})
                return 200, {}, {"finding_id": "f1", "status": "remediated", "updated_by": "op"}
            if rec["path"] == "/api/findings/f2/status":
                return 400, {}, {"error": "status must be one of open, accepted_risk, false_positive, remediated"}
            self.fail(rec["path"])
            return 404, {}, {}

        self.server.state["handler"] = handler
        c = self.client()
        page = c.list_findings(status="open", severity_gte=3, min_confidence=0.75)
        self.assertEqual(page.total, 5)
        self.assertEqual(page.items[0]["finding_id"], "f1")
        res = c.update_finding_status("f1", "remediated")
        self.assertEqual(res["updated_by"], "op")
        with self.assertRaises(JanusError) as cm:
            c.update_finding_status("f2", "bogus")
        self.assertEqual(cm.exception.status, 400)
        with self.assertRaises(ValueError):
            c.update_finding_status("a/b", "open")

    def test_finding_status_update_retries_transient_errors(self):
        counts = {"calls": 0}

        def handler(rec):
            if rec["path"] == "/api/findings/f-retry/status":
                counts["calls"] += 1
                if counts["calls"] == 1:
                    return 503, {"Retry-After": "0"}, {"error": "unavailable"}
                return 200, {}, {"finding_id": "f-retry", "status": "remediated"}
            return 404, {}, {}

        self.server.state["handler"] = handler
        c = self.client(max_retries=1)
        out = c.update_finding_status("f-retry", "remediated")
        self.assertEqual(out["status"], "remediated")
        self.assertEqual(counts["calls"], 2)


class TestCasesETagIdempotencyAndMigrations(ClientTestCase):
    def test_case_etag_and_idempotency_workflow(self):
        current_etag = ['"v1"']
        case = {"case_id": "c-1", "title": "Weak TLS", "summary": "", "status": "new",
                "priority": "high", "queue": "triage", "assignee": "", "finding_ids": ["f1"], "etag": '"v1"'}

        def handler(rec):
            key = (rec["method"], rec["path"])
            if key == ("POST", "/api/cases"):
                self.assertEqual(rec["headers"].get("Idempotency-Key"), "create-1")
                return 201, {"ETag": current_etag[0]}, case
            if key == ("GET", "/api/cases"):
                self.assertIn("status=new", rec["query"])
                self.assertIn("overdue=true", rec["query"])
                return 200, {}, [case]
            if key == ("GET", "/api/cases/c-1"):
                if rec["headers"].get("If-None-Match") == current_etag[0]:
                    return 304, {"ETag": current_etag[0]}, None
                return 200, {"ETag": current_etag[0]}, case
            if key == ("PUT", "/api/cases/c-1"):
                if rec["headers"].get("If-Match") != current_etag[0]:
                    return 412, {"ETag": current_etag[0]}, {"error": "case precondition failed", "code": "precondition_failed"}
                case.update(rec["body"])
                current_etag[0] = '"v2"'
                case["etag"] = '"v2"'
                return 200, {"ETag": '"v2"'}, case
            self.fail(f"{key} not handled")
            return 404, {}, {}

        self.server.state["handler"] = handler
        c = self.client()
        created = c.create_case("Weak TLS", priority="high", queue="triage", finding_ids=["f1"], idempotency_key="create-1")
        self.assertEqual(created["etag"], '"v1"')
        self.assertEqual(len(c.list_cases(status="new", overdue=True)), 1)

        c1 = c.get_case("c-1")
        self.assertIsNone(c.get_case("c-1", if_none_match=c1["etag"]))
        in_prog = case_fields(c1, status="in_progress")
        with self.assertRaises(PreconditionFailedError) as cm:
            c.update_case("c-1", in_prog, if_match='"stale"')
        self.assertEqual(cm.exception.code, "precondition_failed")
        updated = c.update_case("c-1", in_prog, if_match=c1["etag"])
        self.assertEqual(updated["status"], "in_progress")
        self.assertEqual(updated["etag"], '"v2"')
        self.assertEqual(updated["finding_ids"], ["f1"])

    def test_migration_enqueue_approval_and_step_up(self):
        def handler(rec):
            self.assertEqual(rec["path"], "/api/migrations/enqueue")
            if not rec["body"]["dry_run"]:
                if rec["headers"].get("X-Janus-Step-Up") != "su_ok":
                    return 403, {}, {"error": "step-up token required", "code": "step_up_required"}
                return 202, {"X-Janus-Approval-Status": "pending"}, {"command_id": "cmd-9"}
            return 202, {"X-Janus-Approval-Status": "not_required"}, {"command_id": "cmd-8"}

        self.server.state["handler"] = handler
        c = self.client()
        dry = c.enqueue_migration("h1", "nginx", "pqc", "/etc/nginx.conf", dry_run=True)
        self.assertEqual(dry["approval_status"], "not_required")
        with self.assertRaises(ForbiddenError) as cm:
            c.enqueue_migration("h1", "nginx", "pqc", "/etc/nginx.conf", dry_run=False)
        self.assertEqual(cm.exception.code, "step_up_required")
        held = c.enqueue_migration("h1", "nginx", "pqc", "/etc/nginx.conf", dry_run=False, step_up_token="su_ok")
        self.assertEqual(held["approval_status"], "pending")
        self.assertEqual(held["command_id"], "cmd-9")


class TestErrorsAndRetries(ClientTestCase):
    def test_typed_status_exceptions(self):
        mapping = {
            401: (AuthenticationError, "bad creds"),
            403: (ForbiddenError, "forbidden: admin role required"),
            404: (NotFoundError, "not found"),
            409: (ConflictError, "conflict"),
            412: (PreconditionFailedError, "etag mismatch"),
            422: (UnprocessableEntityError, "key reuse"),
            500: (ServerError, "internal"),
        }
        for code, (exc_type, text) in mapping.items():
            with self.subTest(status=code):
                self.server.state["handler"] = lambda rec, c=code, t=text: (c, {}, t + "\n")
                c = self.client(max_retries=0)
                with self.assertRaises(exc_type) as cm:
                    c.get_overview()
                self.assertEqual(cm.exception.status, code)
                self.assertEqual(cm.exception.message, text)
                self.assertEqual(cm.exception.code, "")

    def test_json_error_code_preserved(self):
        self.server.state["handler"] = lambda rec: (403, {}, {"error": "step-up token required", "code": "step_up_required"})
        c = self.client(max_retries=0)
        with self.assertRaises(ForbiddenError) as cm:
            c.get_overview()
        self.assertEqual(cm.exception.code, "step_up_required")
        self.assertIn("step_up_required", str(cm.exception))

    def test_429_and_503_retries_honor_retry_after(self):
        counts = {"ov": 0, "post": 0, "post_idem": 0}

        def handler(rec):
            if rec["path"] == "/api/overview":
                counts["ov"] += 1
                if counts["ov"] < 3:
                    return 503, {"Retry-After": "0"}, {"error": "unavailable"}
                return 200, {}, {"assets": 2}
            if rec["path"] == "/api/cases":
                if rec["headers"].get("Idempotency-Key"):
                    counts["post_idem"] += 1
                else:
                    counts["post"] += 1
                return 503, {}, {"error": "no"}
            return 404, {}, {}

        self.server.state["handler"] = handler
        c = self.client(max_retries=2)
        self.assertEqual(c.get_overview()["assets"], 2)
        self.assertEqual(counts["ov"], 3)
        self.assertEqual(len(self.sleeps), 2, "backoff sleeps must use injected sleep")

        with self.assertRaises(ServerError):
            c.create_case("t")
        self.assertEqual(counts["post"], 1, "non-idempotent POST must not retry 503")

        with self.assertRaises(ServerError):
            c.create_case("t", idempotency_key="k")
        self.assertEqual(counts["post_idem"], 3, "idempotent POST may retry 503 up to max_retries")

    def test_429_rate_limit_exception_after_retries(self):
        self.server.state["handler"] = lambda rec: (429, {"Retry-After": "2.5"}, {"error": "slow down"})
        c = self.client(max_retries=1)
        with self.assertRaises(RateLimitError) as cm:
            c.get_overview()
        self.assertEqual(cm.exception.retry_after, 2.5)
        self.assertEqual(self.sleeps, [2.5], "rate limit sleep must honor Retry-After and not really sleep")

    def test_malformed_json_and_network_error(self):
        self.server.state["handler"] = lambda rec: (200, {}, b"not-json")
        # Mock handler JSON-encodes bytes unless they are bytes; our test server
        # passes bytes through directly.
        c = self.client(max_retries=0)
        with self.assertRaises(JanusError) as cm:
            c.get_overview()
        self.assertEqual(cm.exception.status, 200)

        # Closed listener -> connection refused -> transport error with status 0.
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        c2 = self.client(f"http://127.0.0.1:{port}", max_retries=1)
        with self.assertRaises(JanusError) as cm2:
            c2.health()
        self.assertEqual(cm2.exception.status, 0)


if __name__ == "__main__":
    unittest.main()
