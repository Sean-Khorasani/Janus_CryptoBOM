"""Live smoke script for the Python SDK against a running Janus server API.

Usage:
    JANUS_SMOKE_OP_PASS=... JANUS_SMOKE_VIEW_PASS=... \
        python3 -B sdk/python/tests/smoke_live.py http://127.0.0.1:8080

The target server must have operator user ``op-sdk`` and viewer ``view-sdk`` in
tenant ``tenant-a`` with assets host-1..host-3 and findings finding-1/finding-2
(see TestSDKsAgainstRealServerStack in server/internal/httpapi).
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from janus_sdk import (  # noqa: E402
    AuthenticationError,
    ForbiddenError,
    JanusClient,
    JanusError,
    PreconditionFailedError,
    case_fields,
)


def expect_error(exc_type, fn, status):
    try:
        fn()
    except exc_type as exc:
        if exc.status != status:
            raise AssertionError(f"expected status {status}, got {exc.status}: {exc}") from exc
        return exc
    raise AssertionError(f"expected {exc_type.__name__} with status {status}")


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit("usage: smoke_live.py <base_url>")
    base_url = sys.argv[1]
    op_pass = os.environ["JANUS_SMOKE_OP_PASS"]
    view_pass = os.environ["JANUS_SMOKE_VIEW_PASS"]

    c = JanusClient(base_url)
    assert c.health()["status"] == "ok"
    expect_error(AuthenticationError, lambda: c.get_overview(), 401)
    expect_error(AuthenticationError, lambda: c.login("op-sdk", "wrong-password"), 401)
    assert c.login("op-sdk", op_pass)["role"] == "operator"

    ov = c.get_overview()
    assert ov["assets"] == 3 and ov["readiness_score"] == 78, ov

    page = c.list_assets(limit=2)
    assert page.total == 3 and len(page) == 2, (page.total, len(page))
    hosts = sorted(a["host_uuid"] for a in c.iter_assets(page_size=1))
    assert hosts == ["host-1", "host-2", "host-3"], hosts

    open_findings = c.list_findings(status="open")
    assert any(f["finding_id"] == "finding-1" for f in open_findings.items), open_findings

    expect_error(JanusError, lambda: c.update_finding_status("finding-1", "not-a-status"), 400)
    upd = c.update_finding_status("finding-1", "remediated")
    assert upd["status"] == "remediated" and upd["updated_by"] == "op-sdk", upd
    expect_error(JanusError, lambda: c.update_finding_status("foreign-f", "open"), 404)

    v = JanusClient(base_url, token=None)
    v.login("view-sdk", view_pass)
    expect_error(ForbiddenError, lambda: v.update_finding_status("finding-1", "open"), 403)
    expect_error(ForbiddenError, lambda: v.create_case("Viewer case", priority="low", queue="triage"), 403)

    # Use finding-2 so repeated runs on a persistent server remain independent.
    created1 = c.create_case(
        "Py SDK case", summary="from python", priority="high", queue="triage",
        finding_ids=["finding-2"], idempotency_key="py-sdk-case-key-1",
    )
    created2 = c.create_case(
        "Py SDK case", summary="from python", priority="high", queue="triage",
        finding_ids=["finding-2"], idempotency_key="py-sdk-case-key-1",
    )
    assert created1["case_id"] == created2["case_id"], (created1, created2)

    got = c.get_case(created1["case_id"])
    assert got and got.get("etag"), got
    assert c.get_case(got["case_id"], if_none_match=got["etag"]) is None

    fields = case_fields(got, status="in_progress")
    expect_error(
        PreconditionFailedError,
        lambda: c.update_case(got["case_id"], fields, if_match='"stale-etag"'),
        412,
    )
    updated = c.update_case(got["case_id"], fields, if_match=got["etag"])
    assert updated["status"] == "in_progress" and updated["etag"] != got["etag"], updated

    dry = c.enqueue_migration("host-1", "nginx", "pqc", "/etc/nginx/nginx.conf", dry_run=True)
    assert dry["approval_status"] == "not_required", dry
    su = expect_error(
        ForbiddenError,
        lambda: c.enqueue_migration("host-1", "nginx", "pqc", "/etc/nginx/nginx.conf", dry_run=False),
        403,
    )
    assert su.code == "step_up_required", su

    # Versioned /api/v1 alias works through the same client with api_prefix.
    v1 = JanusClient(base_url, api_prefix="/api/v1")
    v1.login("op-sdk", op_pass)
    assert v1.get_overview()["assets"] == 3

    print("PY_SDK_SMOKE_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
