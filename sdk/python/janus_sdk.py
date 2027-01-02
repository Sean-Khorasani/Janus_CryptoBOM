"""Official Python client for the Janus CryptoBOM HTTP API (stdlib only).

Requires Python 3.9+ and no third-party packages. Supports bearer JWT or ``jn_``
API tokens, username/password (+ optional TOTP) login, MFA step-up tokens,
offset and keyset cursor pagination, ``Idempotency-Key`` on case creation,
``ETag``/``If-Match`` optimistic concurrency on SOC cases, ``X-Janus-Step-Up`` on
active migrations, typed exceptions and bounded retries on 429 and (for
idempotent requests) 502/503/504 and transient transport errors.
"""

from __future__ import annotations

import datetime as _dt
import email.utils as _email_utils
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Optional

__all__ = [
    "JanusClient",
    "Page",
    "case_fields",
    "JanusError",
    "AuthenticationError",
    "ForbiddenError",
    "NotFoundError",
    "ConflictError",
    "PreconditionFailedError",
    "UnprocessableEntityError",
    "RateLimitError",
    "ServerError",
]

DEFAULT_TIMEOUT = 30.0
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
USER_AGENT = "janus-python-sdk"
VALID_FINDING_STATUSES = ("open", "accepted_risk", "false_positive", "remediated")
VALID_CASE_STATUSES = ("new", "triaged", "in_progress", "pending_approval", "resolved", "closed")
VALID_CASE_PRIORITIES = ("low", "medium", "high", "critical")


class JanusError(Exception):
    """Base error for API and transport failures.

    ``status`` is the HTTP status code for HTTP error responses, or ``0`` for
    transport failures that did not produce an HTTP response.
    """

    def __init__(self, message: str, status: int = 0, code: str = "", body: str = ""):
        self.message = message or ""
        self.status = status
        self.code = code or ""
        self.body = body or ""
        prefix = f"janus api error {status}" if status else "janus transport error"
        if self.code:
            super().__init__(f"{prefix} ({self.code}): {self.message}")
        else:
            super().__init__(f"{prefix}: {self.message}")


class AuthenticationError(JanusError):
    """401 Unauthorized."""


class ForbiddenError(JanusError):
    """403 Forbidden (insufficient role/scope, consent, step-up or residency)."""


class NotFoundError(JanusError):
    """404 Not Found (missing or cross-tenant resource)."""


class ConflictError(JanusError):
    """409 Conflict (duplicate, state conflict or in-flight idempotency key)."""


class PreconditionFailedError(JanusError):
    """412 Precondition Failed (stale If-Match ETag)."""


class UnprocessableEntityError(JanusError):
    """422 Unprocessable Entity (idempotency key reused with a different body)."""


class RateLimitError(JanusError):
    """429 Too Many Requests. ``retry_after`` holds the parsed header value if any."""

    def __init__(self, message: str, status: int = 429, code: str = "", body: str = "", retry_after: Optional[float] = None):
        super().__init__(message, status=status, code=code, body=body)
        self.retry_after = retry_after


class ServerError(JanusError):
    """5xx Server Error."""


_STATUS_EXCEPTIONS = {
    401: AuthenticationError,
    403: ForbiddenError,
    404: NotFoundError,
    409: ConflictError,
    412: PreconditionFailedError,
    422: UnprocessableEntityError,
}


@dataclass
class Page:
    """One page of list results. Iterating over ``Page`` yields its items."""

    items: List[dict]
    total: int
    next_cursor: str = ""

    def __iter__(self) -> Iterator[dict]:
        return iter(self.items)

    def __len__(self) -> int:
        return len(self.items)

    def __getitem__(self, index: int) -> dict:
        return self.items[index]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so bearer credentials are never forwarded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N802
        return None


def _normalize_base(base_url: str, api_prefix: Optional[str]) -> tuple[str, str]:
    raw = (base_url or "").strip().rstrip("/")
    if not raw:
        raise ValueError("base_url is required")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("base_url must be an http:// or https:// URL with a host")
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
        prefix = api_prefix.strip()
        if prefix in ("", "/"):
            raise ValueError("api_prefix must be a non-empty path such as /api")
        if not prefix.startswith("/"):
            prefix = "/" + prefix
        prefix = prefix.rstrip("/")
    else:
        prefix = detected or "/api"
    origin = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, path, "", "")).rstrip("/")
    return origin, prefix


def _segment(value: str, label: str = "identifier") -> str:
    s = (value or "").strip()
    if not s or "/" in s or "\x00" in s or "\r" in s or "\n" in s:
        raise ValueError(f"{label} must be non-empty and contain no slashes or control characters")
    return urllib.parse.quote(s, safe="")


def _param_value(value: Any) -> Any:
    if isinstance(value, bool):
        return "true" if value else "false"
    return value


def _parse_retry_after(headers: Any) -> Optional[float]:
    if headers is None:
        return None
    raw = headers.get("Retry-After")
    if not raw:
        return None
    raw = str(raw).strip()
    try:
        secs = float(raw)
        return max(0.0, min(secs, 10.0))
    except ValueError:
        pass
    try:
        dt = _email_utils.parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_dt.timezone.utc)
        now = _dt.datetime.now(_dt.timezone.utc)
        return max(0.0, min((dt - now).total_seconds(), 10.0))
    except (TypeError, ValueError, OverflowError):
        return None


def case_fields(case: dict, **overrides: Any) -> dict:
    """Build a full PUT /api/cases/{id} body from a Case dict, applying overrides.

    The server treats PUT as full replacement and requires title, status,
    priority and queue; this helper preserves the rest of an existing case so
    read-modify-write with ``if_match=case["etag"]`` is concise.
    """
    due = case.get("due_at") or ""
    body = {
        "title": case.get("title", ""),
        "summary": case.get("summary", ""),
        "status": case.get("status", ""),
        "priority": case.get("priority", ""),
        "queue": case.get("queue", ""),
        "assignee": case.get("assignee", ""),
        "finding_ids": list(case.get("finding_ids") or []),
    }
    if due:
        body["due_at"] = due
    body.update(overrides)
    return body


class JanusClient:
    """Synchronous Janus API client.

    ``base_url`` may be the server origin (``http://localhost:8080``), or end in
    ``/api`` or ``/api/v1``. Pass ``api_prefix="/api/v1"`` explicitly to use the
    versioned alias on an origin URL. ``token`` may be a JWT or a ``jn_`` API token.
    """

    def __init__(
        self,
        base_url: str,
        token: Optional[str] = None,
        api_prefix: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_retries: int = 2,
        user_agent: str = USER_AGENT,
        opener: Optional[urllib.request.OpenerDirector] = None,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.base_url, self.api_prefix = _normalize_base(base_url, api_prefix)
        self.token = (token or "").strip() or None
        self.timeout = float(timeout)
        self.max_retries = max(0, int(max_retries))
        self.user_agent = user_agent or USER_AGENT
        self._opener = opener or urllib.request.build_opener(_NoRedirect())
        self._sleep = sleep

    def set_token(self, token: Optional[str]) -> None:
        """Set or clear the bearer token used by subsequent requests."""
        self.token = (token or "").strip() or None

    def _url(self, path: str, params: Optional[dict] = None) -> str:
        url = f"{self.base_url}{self.api_prefix}{path}"
        if params:
            cleaned = {k: _param_value(v) for k, v in params.items() if v is not None}
            if cleaned:
                url += "?" + urllib.parse.urlencode(cleaned)
        return url

    def _retry_delay(self, headers: Any, attempt: int) -> float:
        retry_after = _parse_retry_after(headers)
        if retry_after is not None:
            return retry_after
        return min(0.2 * (2 ** min(attempt, 6)), 2.0)

    def _raise_api_error(self, status: int, headers: Any, raw: bytes) -> None:
        text = raw.decode("utf-8", errors="replace").strip()
        message = ""
        code = ""
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError):
            payload = {}
        if isinstance(payload, dict) and (payload.get("error") or payload.get("code")):
            message = str(payload.get("error") or "")
            code = str(payload.get("code") or "")
        if not message:
            message = text or f"HTTP {status}"
        message = message[:1024]
        body = text[:4096]
        if status == 429:
            raise RateLimitError(
                message, status=status, code=code, body=body,
                retry_after=_parse_retry_after(headers),
            )
        exc_cls = _STATUS_EXCEPTIONS.get(status, ServerError if status >= 500 else JanusError)
        raise exc_cls(message, status=status, code=code, body=body)

    def _request(
        self,
        method: str,
        path: str,
        params: Optional[dict] = None,
        body: Optional[dict] = None,
        headers: Optional[dict] = None,
        expected: tuple[int, ...] = (200,),
        idempotent: bool = False,
        allow_status: tuple[int, ...] = (),
    ) -> tuple[int, Any, Any]:
        """Execute request and return ``(status, headers, decoded_or_None)``.

        When ``status`` is in ``allow_status`` (e.g. 304), the raw response body is
        returned as bytes instead of decoded JSON.
        """
        url = self._url(path, params)
        data = None
        req_headers = {
            "Accept": "application/json",
            "User-Agent": self.user_agent,
        }
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
        if self.token:
            req_headers["Authorization"] = f"Bearer {self.token}"
        for k, v in (headers or {}).items():
            if v:
                req_headers[k] = v

        retryable_transport = method in ("GET", "HEAD") or idempotent
        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
            try:
                with self._opener.open(req, timeout=self.timeout) as resp:
                    status = resp.status
                    resp_headers = resp.headers
                    raw = resp.read(MAX_RESPONSE_BYTES + 1)
            except urllib.error.HTTPError as exc:
                status = exc.code
                resp_headers = exc.headers
                try:
                    raw = exc.read(MAX_RESPONSE_BYTES + 1)
                finally:
                    exc.close()
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
                if retryable_transport and attempt < self.max_retries:
                    self._sleep(self._retry_delay(None, attempt))
                    continue
                raise JanusError(f"request failed: {exc}", status=0) from exc

            if len(raw) > MAX_RESPONSE_BYTES:
                raise JanusError("response body exceeds client limit", status=status)

            should_retry_status = status == 429 or (
                retryable_transport and status in (502, 503, 504)
            )
            if should_retry_status and attempt < self.max_retries:
                self._sleep(self._retry_delay(resp_headers, attempt))
                continue

            if status in expected:
                if status == 204 or not raw or not raw.strip():
                    return status, resp_headers, {}
                try:
                    return status, resp_headers, json.loads(raw.decode("utf-8"))
                except (ValueError, UnicodeDecodeError) as exc:
                    raise JanusError("invalid JSON in success response", status=status, body=raw[:512].decode("utf-8", "replace")) from exc
            if status in allow_status:
                return status, resp_headers, raw
            self._raise_api_error(status, resp_headers, raw)
        raise JanusError("request failed after retries", status=0)

    # -- auth & health ---------------------------------------------------
    def login(self, username: str, password: str, totp_code: Optional[str] = None) -> dict:
        """Authenticate and store the returned JWT on this client."""
        payload: Dict[str, str] = {"username": username, "password": password}
        if totp_code:
            payload["totp_code"] = totp_code
        _, _, out = self._request("POST", "/auth/login", body=payload, expected=(200,))
        tok = out.get("token") if isinstance(out, dict) else None
        if tok:
            self.set_token(tok)
        return out

    def step_up(self, password: str, totp_code: str) -> str:
        """Exchange password + TOTP code for a short-lived step-up token."""
        _, _, out = self._request(
            "POST", "/auth/step-up",
            body={"password": password, "code": totp_code},
            expected=(200,),
        )
        return out["step_up_token"]

    def health(self) -> dict:
        """Public server health (no authentication required)."""
        _, _, out = self._request("GET", "/health", expected=(200,), idempotent=True)
        return out

    # -- posture & findings ----------------------------------------------
    def get_overview(self) -> dict:
        _, _, out = self._request("GET", "/overview", expected=(200,), idempotent=True)
        return out

    def list_assets(
        self,
        limit: int = 500,
        offset: int = 0,
        search: Optional[str] = None,
        status: Optional[str] = None,
        os_name: Optional[str] = None,
        severity: Optional[int] = None,
        sort: Optional[str] = None,
        order: Optional[str] = None,
        cursor: Optional[str] = None,
    ) -> Page:
        params = {
            "limit": int(limit) if limit > 0 else 500,
            "offset": max(int(offset), 0),
            "search": search,
            "status": status,
            "os_name": os_name,
            "severity": severity,
            "sort": sort,
            "order": order,
            "cursor": cursor,
        }
        _, headers, items = self._request("GET", "/assets", params=params, expected=(200,), idempotent=True)
        items = list(items or [])
        raw_total = headers.get("X-Total-Count") if headers is not None else None
        try:
            total = int(raw_total) if raw_total is not None else len(items)
        except (TypeError, ValueError):
            total = len(items)
        next_cursor = (headers.get("X-Next-Cursor") or "") if headers is not None else ""
        return Page(items=items, total=total, next_cursor=next_cursor)

    def iter_assets(self, page_size: int = 500, **filters: Any) -> Iterator[dict]:
        """Yield all matching assets across pages (cursor or offset based)."""
        limit = int(page_size) if page_size > 0 else 500
        cursor = filters.pop("cursor", None)
        offset = int(filters.pop("offset", 0))
        seen = 0
        while True:
            page = self.list_assets(limit=limit, offset=offset, cursor=cursor, **filters)
            for item in page.items:
                yield item
            if not page.items:
                return
            seen += len(page.items)
            if page.next_cursor:
                if page.next_cursor == cursor:
                    raise JanusError("server returned a non-advancing pagination cursor")
                cursor = page.next_cursor
                offset = 0
                continue
            offset += len(page.items)
            if page.total > 0 and seen >= page.total:
                return
            if page.total == 0 and len(page.items) < limit:
                return

    def list_findings(
        self,
        limit: int = 200,
        offset: int = 0,
        search: Optional[str] = None,
        status: Optional[str] = None,
        severity_gte: Optional[int] = None,
        severity_lte: Optional[int] = None,
        min_confidence: Optional[float] = None,
        sort: Optional[str] = None,
        order: Optional[str] = None,
        cursor: Optional[str] = None,
    ) -> Page:
        params = {
            "limit": int(limit) if limit > 0 else 200,
            "offset": max(int(offset), 0),
            "search": search,
            "status": status,
            "severity_gte": severity_gte,
            "severity_lte": severity_lte,
            "min_confidence": min_confidence,
            "sort": sort,
            "order": order,
            "cursor": cursor,
        }
        _, headers, items = self._request("GET", "/findings", params=params, expected=(200,), idempotent=True)
        items = list(items or [])
        raw_total = headers.get("X-Total-Count") if headers is not None else None
        try:
            total = int(raw_total) if raw_total is not None else len(items)
        except (TypeError, ValueError):
            total = len(items)
        next_cursor = (headers.get("X-Next-Cursor") or "") if headers is not None else ""
        return Page(items=items, total=total, next_cursor=next_cursor)

    def update_finding_status(self, finding_id: str, status: str) -> dict:
        """Set status to one of open, accepted_risk, false_positive, remediated."""
        seg = _segment(finding_id, "finding_id")
        _, _, out = self._request(
            "PUT", f"/findings/{seg}/status", body={"status": status}, expected=(200,),
            idempotent=True,
        )
        return out

    # -- SOC cases --------------------------------------------------------
    def list_cases(
        self,
        status: Optional[str] = None,
        priority: Optional[str] = None,
        queue: Optional[str] = None,
        assignee: Optional[str] = None,
        overdue: Optional[bool] = None,
        q: Optional[str] = None,
    ) -> List[dict]:
        params = {
            "status": status, "priority": priority, "queue": queue,
            "assignee": assignee, "overdue": overdue, "q": q,
        }
        _, _, out = self._request("GET", "/cases", params=params, expected=(200,), idempotent=True)
        return list(out or [])

    def create_case(
        self,
        title: str,
        summary: str = "",
        status: Optional[str] = None,
        priority: Optional[str] = None,
        queue: Optional[str] = None,
        assignee: Optional[str] = None,
        due_at: Optional[str] = None,
        finding_ids: Optional[List[str]] = None,
        idempotency_key: Optional[str] = None,
    ) -> dict:
        """Create a SOC case, optionally with an Idempotency-Key for safe retry."""
        body: Dict[str, Any] = {"title": title, "summary": summary}
        for key, val in (
            ("status", status), ("priority", priority), ("queue", queue),
            ("assignee", assignee), ("due_at", due_at), ("finding_ids", finding_ids),
        ):
            if val is not None:
                body[key] = val
        headers = {"Idempotency-Key": idempotency_key} if idempotency_key else {}
        _, resp_headers, out = self._request(
            "POST", "/cases", body=body, headers=headers, expected=(201,),
            idempotent=bool(idempotency_key),
        )
        out = dict(out)
        if resp_headers is not None and resp_headers.get("ETag"):
            out["etag"] = resp_headers.get("ETag")
        return out

    def get_case(self, case_id: str, if_none_match: Optional[str] = None) -> Optional[dict]:
        """Fetch a case. Returns None when ``if_none_match`` matches (HTTP 304).

        On a 200 response the ``etag`` key is always populated from the response
        ``ETag`` header when present.
        """
        seg = _segment(case_id, "case_id")
        headers = {"If-None-Match": if_none_match} if if_none_match else {}
        status, resp_headers, out = self._request(
            "GET", f"/cases/{seg}", headers=headers, expected=(200,),
            idempotent=True, allow_status=(304,),
        )
        if status == 304:
            return None
        out = dict(out)
        if resp_headers is not None and resp_headers.get("ETag"):
            out["etag"] = resp_headers.get("ETag")
        return out

    def update_case(self, case_id: str, fields: dict, if_match: Optional[str] = None) -> dict:
        """Replace a case (PUT). ``fields`` must include title/status/priority/queue.

        Pass ``if_match`` (an ETag) for optimistic concurrency: stale ETags raise
        ``PreconditionFailedError`` (status 412, code ``precondition_failed``).
        """
        seg = _segment(case_id, "case_id")
        headers = {"If-Match": if_match} if if_match else {}
        _, resp_headers, out = self._request(
            "PUT", f"/cases/{seg}", body=fields, headers=headers, expected=(200,),
        )
        out = dict(out)
        if resp_headers is not None and resp_headers.get("ETag"):
            out["etag"] = resp_headers.get("ETag")
        return out

    # -- migrations -------------------------------------------------------
    def enqueue_migration(
        self,
        host_uuid: str,
        target_service: str,
        migration_profile: str,
        config_path: str,
        patch_unified_diff: Optional[str] = None,
        dry_run: bool = True,
        step_up_token: Optional[str] = None,
    ) -> dict:
        """Enqueue a migration command and include ``approval_status`` in result.

        Non-dry-run commands require a valid ``step_up_token`` (from ``step_up``)
        when MFA step-up is enforced. When a tenant m-of-n approval policy holds
        the command, ``approval_status`` is ``"pending"`` and the command is not
        delivered to agents until approved.
        """
        body: Dict[str, Any] = {
            "host_uuid": host_uuid,
            "target_service": target_service,
            "migration_profile": migration_profile,
            "config_path": config_path,
            "dry_run": bool(dry_run),
        }
        if patch_unified_diff:
            body["patch_unified_diff"] = patch_unified_diff
        headers = {"X-Janus-Step-Up": step_up_token} if step_up_token else {}
        _, resp_headers, out = self._request(
            "POST", "/migrations/enqueue", body=body, headers=headers, expected=(202,),
        )
        result = dict(out)
        approval = (resp_headers.get("X-Janus-Approval-Status") if resp_headers is not None else None) or "not_required"
        result["approval_status"] = approval
        return result
