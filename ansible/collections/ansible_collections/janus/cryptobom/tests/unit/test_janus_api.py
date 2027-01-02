import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

COLLECTIONS_ROOT = Path(__file__).resolve().parents[5]
if str(COLLECTIONS_ROOT) not in sys.path:
    sys.path.insert(0, str(COLLECTIONS_ROOT))

from ansible_collections.janus.cryptobom.plugins.module_utils.janus_api import (  # noqa: E402
    JanusAPI,
    JanusAPIError,
    agent_group_needs_update,
    api_from_module,
    find_agent_group,
    find_plugin,
    normalize_base_url,
    plugin_needs_update,
)


class FakeJanusServer:
    def __init__(self):
        self.requests = []
        self.routes = {}
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode("utf-8") if length else ""
                body = json.loads(raw) if raw else None
                path = self.path.split("?", 1)[0]
                req = {
                    "method": self.command,
                    "path": path,
                    "query": self.path.split("?", 1)[1] if "?" in self.path else "",
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                }
                outer.requests.append(req)
                handler = outer.routes.get((self.command, path))
                if handler is None:
                    status, headers, payload = 404, {}, {"error": "not found"}
                else:
                    status, headers, payload = handler(req)
                if isinstance(payload, (dict, list)):
                    data = json.dumps(payload).encode("utf-8")
                    headers = {"Content-Type": "application/json", **headers}
                elif isinstance(payload, str):
                    data = payload.encode("utf-8")
                elif payload is None:
                    data = b""
                else:
                    data = payload
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if data:
                    self.wfile.write(data)

            do_GET = _handle
            do_POST = _handle
            do_PUT = _handle
            do_DELETE = _handle

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class HelperTests(unittest.TestCase):
    def test_normalize_base_url(self):
        self.assertEqual(normalize_base_url("http://localhost:8080"), "http://localhost:8080/api")
        self.assertEqual(normalize_base_url("http://localhost:8080/"), "http://localhost:8080/api")
        self.assertEqual(normalize_base_url("http://localhost:8080/api"), "http://localhost:8080/api")
        self.assertEqual(normalize_base_url("http://localhost:8080/api/v1"), "http://localhost:8080/api/v1")
        self.assertEqual(
            normalize_base_url("http://localhost:8080/api/v1", "/api"),
            "http://localhost:8080/api",
        )
        self.assertEqual(
            normalize_base_url("http://localhost:8080", "api/v1/"),
            "http://localhost:8080/api/v1",
        )
        for bad in ("", "ftp://example.test", "not-a-url", "http://localhost:8080?x=1", "http://localhost:8080#f"):
            with self.assertRaises(ValueError, msg=bad):
                normalize_base_url(bad)

    def test_plugin_helpers(self):
        plugins = [
            {"plugin_id": "p1", "name": "cng", "version": "1.0", "args": ["-a"], "description": "", "enabled": True},
            {"plugin_id": "p2", "name": "other", "version": "2.0"},
        ]
        self.assertEqual(find_plugin(plugins, plugin_id="p2")["name"], "other")
        self.assertEqual(find_plugin(plugins, name="cng", version="1.0")["plugin_id"], "p1")
        self.assertIsNone(find_plugin(plugins, name="cng", version="9.9"))
        desired = {
            "name": "cng", "version": "1.0", "description": "", "command": "/bin/probe",
            "args": ["-a"], "timeout_seconds": 30, "max_memory_mb": 512, "max_cpu_percent": 50, "enabled": True,
        }
        existing = dict(desired)
        existing["plugin_id"] = "p1"
        self.assertFalse(plugin_needs_update(existing, desired))
        changed = dict(desired)
        changed["args"] = ["-b"]
        self.assertTrue(plugin_needs_update(existing, changed))
        changed = dict(desired)
        changed["enabled"] = False
        self.assertTrue(plugin_needs_update(existing, changed))

    def test_agent_group_helpers(self):
        groups = [
            {"group_id": "g1", "name": "Finance Windows", "match_tags": ["Prod", "pci"], "description": ""},
            {"group_id": "g2", "name": "Linux"},
        ]
        self.assertEqual(find_agent_group(groups, group_id="g2")["name"], "Linux")
        self.assertEqual(find_agent_group(groups, name="finance windows")["group_id"], "g1")
        self.assertIsNone(find_agent_group(groups, name="missing"))
        desired = {
            "name": "Finance Windows", "description": "", "priority": 100, "enabled": True,
            "profile_id": "", "match_tags": ["pci", "prod"], "match_business_services": [],
            "match_criticalities": [], "match_os": [], "static_host_uuids": [],
        }
        existing = {
            "group_id": "g1", "name": "Finance Windows", "description": "", "priority": 100, "enabled": True,
            "profile_id": "", "match_tags": ["Prod", "pci"], "match_business_services": [],
            "match_criticalities": [], "match_os": [], "static_host_uuids": [],
        }
        self.assertFalse(agent_group_needs_update(existing, desired))
        changed = dict(desired)
        changed["match_os"] = ["Windows"]
        self.assertTrue(agent_group_needs_update(existing, changed))
        changed = dict(desired)
        changed["priority"] = 10
        self.assertTrue(agent_group_needs_update(existing, changed))


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.srv = FakeJanusServer()
        self.addCleanup(self.srv.close)

    def test_login_auth_errors_and_no_redirect(self):
        token = "test-token-value"

        def login(req):
            if req["body"] == {"username": "alice", "password": "secret-password"}:
                return 200, {}, {"token": token, "role": "operator"}
            return 401, {}, {"error": "invalid credentials"}

        def health(req):
            return 200, {}, {"status": "ok"}

        def overview(req):
            if req["headers"].get("authorization") != f"Bearer {token}":
                return 401, {}, {"error": "unauthorized"}
            return 200, {}, {"assets": 3, "readiness_score": 78}

        def forbidden(req):
            return 403, {}, {"error": "forbidden", "code": "permission_scope"}

        def missing(req):
            return 404, {}, "plain not found"

        def redirect(req):
            return 302, {"Location": "/api/health"}, None

        self.srv.routes.update(
            {
                ("POST", "/api/auth/login"): login,
                ("GET", "/api/health"): health,
                ("GET", "/api/overview"): overview,
                ("GET", "/api/forbidden"): forbidden,
                ("GET", "/api/missing"): missing,
                ("GET", "/api/redirect"): redirect,
            }
        )
        api = JanusAPI(self.srv.url + "/api/v1/", api_prefix="/api")
        self.assertEqual(api.base_url, self.srv.url + "/api")
        self.assertEqual(api.health()["status"], "ok")
        with self.assertRaises(JanusAPIError) as ctx:
            api.get_overview()
        self.assertEqual(ctx.exception.status, 401)
        login_data = api.login("alice", "secret-password")
        self.assertEqual(login_data["token"], token)
        self.assertEqual(api.get_overview()["assets"], 3)
        with self.assertRaises(JanusAPIError) as ctx:
            api.request("GET", "/forbidden", expected=(200,))
        self.assertEqual((ctx.exception.status, ctx.exception.code), (403, "permission_scope"))
        with self.assertRaises(JanusAPIError) as ctx:
            api.request("GET", "/missing", expected=(200,))
        self.assertEqual(ctx.exception.status, 404)
        self.assertIn("plain not found", str(ctx.exception))
        before = len(self.srv.requests)
        with self.assertRaises(JanusAPIError) as ctx:
            api.request("GET", "/redirect", expected=(200,))
        self.assertEqual(ctx.exception.status, 302)
        self.assertEqual(len(self.srv.requests), before + 1, "redirect must not be followed")

    def test_findings_cases_and_fleet_resources(self):
        state = {
            "case": None,
            "etag": '"etag-1"',
            "plugins": [{"plugin_id": "p1", "name": "cng", "version": "1.0", "description": "", "command": "/bin/cng", "args": [], "timeout_seconds": 30, "max_memory_mb": 512, "max_cpu_percent": 50, "enabled": True}],
            "groups": [{"group_id": "g1", "name": "Finance Windows", "description": "", "priority": 100, "enabled": True, "profile_id": "", "match_tags": [], "match_business_services": [], "match_criticalities": [], "match_os": ["Windows"], "static_host_uuids": []}],
        }

        def finding_status(req):
            self.assertEqual(req["method"], "PUT")
            self.assertEqual(req["body"], {"status": "remediated"})
            return 200, {}, {"finding_id": "finding-1", "status": "remediated", "updated_by": "alice"}

        def create_case(req):
            self.assertEqual(req["headers"].get("idempotency-key"), "key-1")
            state["case"] = {"case_id": "case-1", "title": req["body"]["title"], "status": "new"}
            return 201, {"ETag": state["etag"]}, dict(state["case"])

        def case_item(req):
            if req["method"] == "GET":
                if req["headers"].get("if-none-match") == state["etag"]:
                    return 304, {}, None
                return 200, {"ETag": state["etag"]}, dict(state["case"])
            if req["headers"].get("if-match") != state["etag"]:
                return 412, {}, {"error": "precondition failed", "code": "precondition_failed"}
            state["etag"] = '"etag-2"'
            state["case"] = {**state["case"], **req["body"]}
            return 200, {"ETag": state["etag"]}, dict(state["case"])

        def plugins(req):
            if req["method"] == "GET":
                return 200, {}, state["plugins"]
            if req["method"] == "POST":
                saved = dict(req["body"])
                saved.setdefault("plugin_id", "p1")
                state["plugins"] = [saved]
                return 200, {}, saved
            if req["method"] == "DELETE":
                self.assertEqual(req["query"], "id=p1")
                return 200, {}, {"deleted": True}
            return 405, {}, {"error": "method"}

        def groups(req):
            if req["method"] == "GET":
                return 200, {}, state["groups"]
            if req["method"] == "POST":
                saved = dict(req["body"])
                saved.setdefault("group_id", "g1")
                state["groups"] = [saved]
                return 200, {}, saved
            if req["method"] == "DELETE":
                self.assertEqual(req["query"], "id=g1")
                return 200, {}, {"deleted": True}
            return 405, {}, {"error": "method"}

        self.srv.routes.update(
            {
                ("PUT", "/api/findings/finding-1/status"): finding_status,
                ("POST", "/api/cases"): create_case,
                ("GET", "/api/cases/case-1"): case_item,
                ("PUT", "/api/cases/case-1"): case_item,
                ("GET", "/api/fleet/plugins"): plugins,
                ("POST", "/api/fleet/plugins"): plugins,
                ("DELETE", "/api/fleet/plugins"): plugins,
                ("GET", "/api/fleet/groups"): groups,
                ("POST", "/api/fleet/groups"): groups,
                ("DELETE", "/api/fleet/groups"): groups,
            }
        )
        api = JanusAPI(self.srv.url, "test-token")
        self.assertEqual(api.update_finding_status("finding-1", "remediated")["status"], "remediated")
        with self.assertRaises(ValueError):
            api.update_finding_status("bad/id", "open")

        created = api.create_case({"title": "Weak TLS"}, idempotency_key="key-1")
        self.assertEqual((created["case_id"], created["etag"]), ("case-1", '"etag-1"'))
        self.assertIsNone(api.get_case("case-1", if_none_match='"etag-1"'))
        got = api.get_case("case-1")
        self.assertEqual(got["etag"], '"etag-1"')
        with self.assertRaises(JanusAPIError) as ctx:
            api.update_case("case-1", {"status": "in_progress"}, if_match='"stale"')
        self.assertEqual((ctx.exception.status, ctx.exception.code), (412, "precondition_failed"))
        updated = api.update_case("case-1", {"status": "in_progress"}, if_match='"etag-1"')
        self.assertEqual((updated["status"], updated["etag"]), ("in_progress", '"etag-2"'))

        listed = api.list_fleet_plugins()
        existing = find_plugin(listed, name="cng", version="1.0")
        desired = {
            "name": "cng", "version": "1.0", "description": "", "command": "/bin/cng",
            "args": [], "timeout_seconds": 30, "max_memory_mb": 512, "max_cpu_percent": 50, "enabled": True,
        }
        self.assertFalse(plugin_needs_update(existing, desired))
        saved = api.save_fleet_plugin(dict(desired, plugin_id=existing["plugin_id"]))
        self.assertEqual(saved["plugin_id"], "p1")
        self.assertTrue(api.delete_fleet_plugin("p1")["deleted"])
        self.assertEqual(self.srv.requests[-1]["headers"].get("authorization"), "Bearer test-token")

        groups = api.list_agent_groups()
        group = find_agent_group(groups, name="finance windows")
        self.assertEqual(group["group_id"], "g1")
        group_payload = {
            "group_id": "g1", "name": "Finance Windows", "description": "", "priority": 10,
            "enabled": True, "profile_id": "", "match_tags": [], "match_business_services": [],
            "match_criticalities": [], "match_os": ["Windows"], "static_host_uuids": [],
        }
        self.assertTrue(agent_group_needs_update(group, group_payload))
        self.assertEqual(api.save_agent_group(group_payload)["group_id"], "g1")
        self.assertTrue(api.delete_agent_group("g1")["deleted"])

    def test_api_from_module_login_when_no_token(self):
        self.srv.routes[("POST", "/api/auth/login")] = lambda req: (
            200,
            {},
            {"token": "module-token", "role": "operator"},
        )
        self.srv.routes[("GET", "/api/health")] = lambda req: (
            200 if req["headers"].get("authorization") == "Bearer module-token" else 401,
            {},
            {"status": "ok"},
        )

        class FakeModule:
            params = {
                "url": self.srv.url,
                "token": "",
                "username": "alice",
                "password": "pw",
                "totp_code": "123456",
                "api_prefix": "",
                "timeout": 10,
            }

            def fail_json(self, **kwargs):
                raise AssertionError(kwargs)

        api = api_from_module(FakeModule())
        self.assertEqual(api.token, "module-token")
        self.assertEqual(api.health()["status"], "ok")
        login_req = self.srv.requests[0]
        self.assertEqual(login_req["body"], {"username": "alice", "password": "pw", "totp_code": "123456"})


if __name__ == "__main__":
    unittest.main()
