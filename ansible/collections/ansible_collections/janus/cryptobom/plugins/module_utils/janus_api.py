"""Standard-library HTTP client and resource helpers for Janus Ansible modules.

No third-party packages are required: only Python 3 standard library modules.
API semantics mirror the official Go/Python/TypeScript SDKs (bearer auth,
``/api`` / ``/api/v1`` base normalization, typed API errors, idempotency keys,
ETags and no HTTP redirect following to protect bearer tokens).
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Iterable, List, Optional, Tuple


class JanusAPIError(Exception):
    """Raised for non-2xx API responses or transport failures."""

    def __init__(self, message: str, status: int = 0, code: str = "", body: str = ""):
        super().__init__(message)
        self.status = status
        self.code = code or ""
        self.body = body or ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def normalize_base_url(base_url: str, api_prefix: Optional[str] = None) -> str:
    """Normalize origin/``/api``/``/api/v1`` base URLs to a full API prefix."""
    raw = (base_url or "").strip().rstrip("/")
    if not raw:
        raise ValueError("base_url is required")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("base_url must be an http:// or https:// URL")
    if parsed.query or parsed.fragment:
        raise ValueError("base_url must not include a query string or fragment")
    path = parsed.path.rstrip("/")
    detected = ""
    for candidate in ("/api/v1", "/api"):
        if path.endswith(candidate):
            detected = candidate
            path = path[: -len(candidate)]
            break
    if api_prefix:
        prefix = str(api_prefix).strip()
        if not prefix:
            raise ValueError("api_prefix must be a non-empty path")
        if not prefix.startswith("/"):
            prefix = "/" + prefix
        prefix = prefix.rstrip("/")
    else:
        prefix = detected or "/api"
    origin = f"{parsed.scheme}://{parsed.netloc}{path.rstrip('/')}"
    return origin + prefix


def _segment(value: Any, label: str = "identifier") -> str:
    text = str(value or "").strip()
    if not text or "/" in text or any(ch in text for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"{label} must be non-empty without slashes or control characters")
    return urllib.parse.quote(text, safe="")


def find_plugin(plugins: Iterable[Dict[str, Any]], plugin_id: str = "", name: str = "", version: str = "") -> Optional[Dict[str, Any]]:
    """Find a plugin registry entry by id or by (name, version)."""
    plugin_id = (plugin_id or "").strip()
    name = (name or "").strip()
    version = (version or "").strip()
    for entry in plugins or []:
        if plugin_id and entry.get("plugin_id") == plugin_id:
            return entry
        if not plugin_id and name and version and entry.get("name") == name and entry.get("version") == version:
            return entry
    return None


PLUGIN_COMPARE_FIELDS = (
    "name",
    "version",
    "description",
    "command",
    "args",
    "timeout_seconds",
    "max_memory_mb",
    "max_cpu_percent",
    "enabled",
)


def plugin_needs_update(existing: Dict[str, Any], desired: Dict[str, Any]) -> bool:
    """Return True when the desired plugin fields differ from the existing entry."""
    existing = existing or {}
    for field in PLUGIN_COMPARE_FIELDS:
        if field not in desired:
            continue
        old = existing.get(field)
        new = desired.get(field)
        if field == "args":
            old = list(old or [])
            new = list(new or [])
        if field == "description" and old is None:
            old = ""
        if old != new:
            return True
    return False


GROUP_COMPARE_FIELDS = (
    "name",
    "description",
    "priority",
    "enabled",
    "profile_id",
    "match_tags",
    "match_business_services",
    "match_criticalities",
    "match_os",
    "static_host_uuids",
)


def find_agent_group(groups: Iterable[Dict[str, Any]], group_id: str = "", name: str = "") -> Optional[Dict[str, Any]]:
    """Find an agent group by id or case-insensitive name."""
    group_id = (group_id or "").strip()
    wanted = (name or "").strip().lower()
    for group in groups or []:
        if group_id and group.get("group_id") == group_id:
            return group
        if not group_id and wanted and str(group.get("name", "")).strip().lower() == wanted:
            return group
    return None


def agent_group_needs_update(existing: Dict[str, Any], desired: Dict[str, Any]) -> bool:
    """Return True when desired group fields differ from the existing group."""
    existing = existing or {}
    for field in GROUP_COMPARE_FIELDS:
        if field not in desired:
            continue
        old = existing.get(field)
        new = desired.get(field)
        if field in (
            "match_tags",
            "match_business_services",
            "match_criticalities",
            "match_os",
            "static_host_uuids",
        ):
            old = list(old or [])
            new = list(new or [])
            if field in ("match_tags", "match_business_services", "match_criticalities", "match_os"):
                old = sorted(v.lower() for v in old)
                new = sorted(v.lower() for v in new)
        elif field == "description":
            old = old or ""
            new = new or ""
        elif field == "profile_id":
            old = old or ""
            new = new or ""
        if old != new:
            return True
    return False


class JanusAPI:
    """Minimal read/write client for Ansible modules."""

    def __init__(
        self,
        base_url: str,
        token: Optional[str] = None,
        *,
        api_prefix: Optional[str] = None,
        timeout: int = 30,
    ):
        self.base_url = normalize_base_url(base_url, api_prefix)
        self.token = (token or "").strip() or None
        self.timeout = max(1, int(timeout or 30))
        self._opener = urllib.request.build_opener(_NoRedirect)

    def set_token(self, token: Optional[str]) -> None:
        self.token = (token or "").strip() or None

    def _url(self, path: str, query: Optional[Dict[str, Any]] = None) -> str:
        url = self.base_url + path
        if query:
            params = {}
            for key, value in query.items():
                if value is None:
                    continue
                if isinstance(value, bool):
                    value = "true" if value else "false"
                params[key] = value
            encoded = urllib.parse.urlencode(params)
            if encoded:
                url += "?" + encoded
        return url

    def _raise_api_error(self, status: int, body_text: str) -> None:
        code = ""
        message = ""
        try:
            payload = json.loads(body_text) if body_text.strip() else {}
        except ValueError:
            payload = {}
        if isinstance(payload, dict):
            message = str(payload.get("error") or "")
            code = str(payload.get("code") or "")
        if not message:
            message = body_text.strip()[:1024] or f"HTTP {status}"
        raise JanusAPIError(message, status=status, code=code, body=body_text[:4096])

    def request(
        self,
        method: str,
        path: str,
        *,
        query: Optional[Dict[str, Any]] = None,
        body: Optional[Any] = None,
        headers: Optional[Dict[str, str]] = None,
        expected: Iterable[int] = (200,),
        allow_status: Iterable[int] = (),
    ) -> Tuple[int, Dict[str, str], Any]:
        url = self._url(path, query)
        data = None
        request_headers = {"Accept": "application/json", "User-Agent": "janus-ansible-collection"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        if self.token:
            request_headers["Authorization"] = f"Bearer {self.token}"
        for key, value in (headers or {}).items():
            if value:
                request_headers[key] = value
        req = urllib.request.Request(url, data=data, headers=request_headers, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout) as response:
                status = response.getcode()
                raw = response.read().decode("utf-8", errors="replace")
                resp_headers = {k: v for k, v in response.headers.items()}
        except urllib.error.HTTPError as exc:
            status = exc.code
            raw = exc.read().decode("utf-8", errors="replace") if exc.fp is not None else ""
            resp_headers = {k: v for k, v in (exc.headers or {}).items()}
        except urllib.error.URLError as exc:
            raise JanusAPIError(f"request failed: {exc.reason}", status=0) from exc
        except OSError as exc:
            raise JanusAPIError(f"request failed: {exc}", status=0) from exc

        if status in allow_status:
            return status, resp_headers, None
        if status not in set(expected):
            self._raise_api_error(status, raw)
        if not raw.strip():
            return status, resp_headers, None
        try:
            payload = json.loads(raw)
        except ValueError as exc:
            raise JanusAPIError("invalid JSON response", status=status, body=raw[:4096]) from exc
        return status, resp_headers, payload

    def login(self, username: str, password: str, totp_code: Optional[str] = None) -> Dict[str, Any]:
        body: Dict[str, Any] = {"username": username, "password": password}
        if totp_code:
            body["totp_code"] = totp_code
        _, _, data = self.request("POST", "/auth/login", body=body, expected=(200,))
        if isinstance(data, dict) and data.get("token"):
            self.set_token(data["token"])
        return data or {}

    def health(self) -> Dict[str, Any]:
        _, _, data = self.request("GET", "/health", expected=(200,))
        return data or {}

    def get_overview(self) -> Dict[str, Any]:
        _, _, data = self.request("GET", "/overview", expected=(200,))
        return data or {}

    def list_findings(self, **query: Any) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
        _, headers, data = self.request("GET", "/findings", query=query or None, expected=(200,))
        return (data if isinstance(data, list) else []), headers

    def update_finding_status(self, finding_id: str, status: str) -> Dict[str, Any]:
        seg = _segment(finding_id, "finding_id")
        _, _, data = self.request("PUT", f"/findings/{seg}/status", body={"status": status}, expected=(200,))
        return data or {}

    def list_fleet_plugins(self) -> List[Dict[str, Any]]:
        _, _, data = self.request("GET", "/fleet/plugins", expected=(200,))
        return data if isinstance(data, list) else []

    def save_fleet_plugin(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        _, _, data = self.request("POST", "/fleet/plugins", body=payload, expected=(200,))
        return data or {}

    def delete_fleet_plugin(self, plugin_id: str) -> Dict[str, Any]:
        _, _, data = self.request("DELETE", "/fleet/plugins", query={"id": plugin_id}, expected=(200,))
        return data or {}

    def list_agent_groups(self) -> List[Dict[str, Any]]:
        _, _, data = self.request("GET", "/fleet/groups", expected=(200,))
        return data if isinstance(data, list) else []

    def save_agent_group(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        _, _, data = self.request("POST", "/fleet/groups", body=payload, expected=(200,))
        return data or {}

    def delete_agent_group(self, group_id: str) -> Dict[str, Any]:
        _, _, data = self.request("DELETE", "/fleet/groups", query={"id": group_id}, expected=(200,))
        return data or {}

    def create_case(self, payload: Dict[str, Any], idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        headers = {"Idempotency-Key": idempotency_key} if idempotency_key else {}
        _, resp_headers, data = self.request("POST", "/cases", body=payload, headers=headers, expected=(201,))
        result = dict(data or {})
        if resp_headers.get("ETag") or resp_headers.get("etag"):
            result["etag"] = resp_headers.get("ETag") or resp_headers.get("etag")
        return result

    def get_case(self, case_id: str, if_none_match: Optional[str] = None) -> Optional[Dict[str, Any]]:
        seg = _segment(case_id, "case_id")
        headers = {"If-None-Match": if_none_match} if if_none_match else {}
        status, resp_headers, data = self.request(
            "GET", f"/cases/{seg}", headers=headers, expected=(200,), allow_status=(304,)
        )
        if status == 304:
            return None
        result = dict(data or {})
        etag = resp_headers.get("ETag") or resp_headers.get("etag")
        if etag:
            result["etag"] = etag
        return result

    def update_case(self, case_id: str, fields: Dict[str, Any], if_match: Optional[str] = None) -> Dict[str, Any]:
        seg = _segment(case_id, "case_id")
        headers = {"If-Match": if_match} if if_match else {}
        _, resp_headers, data = self.request("PUT", f"/cases/{seg}", body=fields, headers=headers, expected=(200,))
        result = dict(data or {})
        etag = resp_headers.get("ETag") or resp_headers.get("etag")
        if etag:
            result["etag"] = etag
        return result


def connection_arguments() -> Dict[str, Any]:
    """Shared module argument specification for Janus connection settings."""
    return {
        "url": {"type": "str", "required": False, "default": os.environ.get("JANUS_URL"), "no_log": False},
        "token": {"type": "str", "required": False, "no_log": True},
        "username": {"type": "str", "required": False},
        "password": {"type": "str", "required": False, "no_log": True},
        "totp_code": {"type": "str", "required": False, "no_log": True},
        "api_prefix": {"type": "str", "required": False},
        "timeout": {"type": "int", "default": 30},
    }


def api_from_module(module: Any) -> JanusAPI:
    """Build a configured JanusAPI from an AnsibleModule instance."""
    params = module.params
    url = (params.get("url") or os.environ.get("JANUS_URL") or "").strip()
    if not url:
        module.fail_json(msg="url is required (or set JANUS_URL)")
    token = (params.get("token") or os.environ.get("JANUS_TOKEN") or "").strip() or None
    api = JanusAPI(
        url,
        token,
        api_prefix=params.get("api_prefix") or None,
        timeout=params.get("timeout") or 30,
    )
    if not api.token:
        username = (params.get("username") or "").strip()
        password = params.get("password") or ""
        if username:
            try:
                api.login(username, password, params.get("totp_code") or None)
            except (JanusAPIError, ValueError) as exc:
                module.fail_json(msg=f"Janus login failed: {exc}")
    return api
