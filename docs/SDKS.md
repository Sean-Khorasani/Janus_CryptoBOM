# Janus API SDKs (Go, Python and TypeScript/JavaScript)

Janus ships three official first-party HTTP API clients that wrap the REST
contract described in [API_REFERENCE.md](API_REFERENCE.md) and
[`openapi.yaml`](openapi.yaml):

| Language | Package source | Runtime dependencies | Auth, pagination, concurrency & retries |
|---|---|---|---|
| Go | [`server/pkg/janusclient`](../server/pkg/janusclient/client.go) (package `janusclient`; import path is the module path declared in `server/go.mod` plus `/pkg/janusclient` — print it with `cd server && go list -m`) | Standard library only | Bearer JWT or `jn_` API token, login, MFA step-up, offset + keyset cursor pagination, `Idempotency-Key`, `ETag`/`If-Match`/`If-None-Match`, bounded retries |
| Python (3.9+) | [`sdk/python/janus_sdk.py`](../sdk/python/janus_sdk.py) (`import janus_sdk`) | Standard library only (`urllib`, `json`) | Same semantics as the Go client, typed exception hierarchy, redirect refusal |
| TypeScript/JavaScript (Node 18+ / modern browsers) | [`sdk/typescript/janus_sdk.mjs`](../sdk/typescript/janus_sdk.mjs) + [`janus_sdk.d.ts`](../sdk/typescript/janus_sdk.d.ts) | Global `fetch`/`AbortController`/`URL` only; no runtime packages | Same semantics as the Python client, async/await API, typed error classes, `redirect: "manual"` refusal, injectable `fetchImpl`/`sleep` |

The Ansible collection ships at
[`ansible/collections/ansible_collections/janus/cryptobom`](../ansible/collections/ansible_collections/janus/cryptobom/README.md)
(see [Ansible collection](#ansible-collection) below) and the Terraform provider
ships at [`terraform/provider`](../terraform/provider/README.md) (see
[Terraform provider](#terraform-provider) below).

All three clients are tested against the **real server middleware stack**
(auth, RBAC/`ScopeEnforce`, tenant status guard, idempotency middleware and
`/api/v1` alias) in `server/internal/httpapi/sdk_contract_test.go`: the Go client
is called in-process against `httptest.NewServer(httpapi.New(...))`, and that same
live test server is exercised over HTTP by `sdk/python/tests/smoke_live.py`
(pytest-style `unittest` not required; Python 3 stdlib) and
`sdk/typescript/tests/smoke_live.mjs` (Node 18+). The TypeScript SDK also has a
unit suite (`node --test sdk/typescript/tests/*.test.mjs`) covering auth, base
URLs, pagination, ETags, idempotency, retries, redirect refusal and error
mapping. Pure unit tests for retry, timeout, redirect and error-mapping edge
cases live alongside each client.

## Authentication and base URLs

All clients accept the base URL in any of these forms:

- Server origin, for example `http://localhost:8080` → uses prefix `/api`.
- Origin ending in `/api` → uses prefix `/api`.
- Origin ending in `/api/v1` → uses the versioned alias `/api/v1` (the server
  rewrites `/api/v1/...` to `/api/...` before auth/RBAC/idempotency checks and
  returns `Link` canonical headers plus `X-Janus-API-Version`).
- Explicit override: `WithAPIPrefix("/api/v1")` (Go), `api_prefix="/api/v1"`
  (Python) or `apiPrefix: "/api/v1"` (TypeScript/JavaScript).

Authentication options:

- **API token (`jn_...`)**: pass `janusclient.WithToken(os.Getenv("JANUS_API_TOKEN"))`
  (Go), `JanusClient(base_url, token=os.environ["JANUS_API_TOKEN"])` (Python) or
  `new JanusClient(url, { token: process.env.JANUS_API_TOKEN })` (TypeScript/JavaScript).
  Scoped tokens (bound to a permission group via `POST /api/admin/api-tokens`)
  behave exactly as in interactive sessions: missing permissions return `403`.
- **Interactive login**: `Login(ctx, username, password, totpCode)` (Go) or
  `login(username, password, totp_code=...)` (Python) calls `POST /api/auth/login`,
  stores the returned JWT on the client (send `totp_code` when TOTP MFA is
  enabled) and sends `Authorization: Bearer <jwt>` on subsequent requests.
  `SetToken` / `set_token` updates or clears the token at any time (`Client` is
  safe for concurrent use in Go).

## Go quickstart

The client package lives at `server/pkg/janusclient`. Its import path is the
module path declared in `server/go.mod` plus `/pkg/janusclient` (print the exact
string with `cd server && go list -m`). In your program's `go.mod`, require or
`replace` that module to your checkout, then import `<module>/pkg/janusclient`.

For a directly runnable, output-verified example with the concrete import path
already filled in, see `ExampleClient` in `server/pkg/janusclient/client_test.go`
(`go test -v -run ExampleClient ./pkg/janusclient` from `server/`). The example
below uses `<module-from-server-go-mod>` in the import line as that placeholder:

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	janusclient "<module-from-server-go-mod>/pkg/janusclient"
)

func main() {
	client, err := janusclient.New(os.Getenv("JANUS_URL"))
	if err != nil {
		log.Fatal(err)
	}
	if tok := os.Getenv("JANUS_API_TOKEN"); tok != "" {
		client.SetToken(tok)
	} else if _, err := client.Login(context.Background(), os.Getenv("JANUS_USER"), os.Getenv("JANUS_PASSWORD"), ""); err != nil {
		log.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ov, err := client.GetOverview(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("assets=%d findings=%d readiness=%d\n", ov.Assets, ov.Findings, ov.ReadinessScore)

	// Create a SOC case idempotently; retrying with the same key and body replays
	// the cached response instead of creating a second case.
	created, err := client.CreateCase(ctx, janusclient.CaseInput{
		Title: "Weak TLS on edge proxy", Priority: "high", Queue: "triage",
		FindingIDs: []string{"finding-id"},
	}, "ticket-intake-edge-proxy-1")
	if err != nil {
		log.Fatal(err)
	}

	// Optimistic concurrency: update only if nobody changed the case meanwhile.
	fields := created.Input()
	fields.Status = "in_progress"
	updated, err := client.UpdateCase(ctx, created.CaseID, fields, created.ETag)
	if err != nil {
		var apiErr *janusclient.Error
		if errors.As(err, &apiErr) && apiErr.StatusCode == 412 {
			// Re-fetch with GetCase, merge, and retry.
			log.Println("case changed concurrently:", apiErr.Code)
		}
		return
	}
	fmt.Println("case status:", updated.Status)
}
```

To inspect the package documentation from a checkout with the exact module
path resolved automatically:

```bash
cd server
MODULE="$(go list -m)"
go doc "${MODULE}/pkg/janusclient"
go test -count=1 -v -run ExampleClient ./pkg/janusclient
```

## Python quickstart

Put `sdk/python` on `PYTHONPATH` (or copy the single self-contained file
`janus_sdk.py` into your automation project):

```python
import os
from janus_sdk import (
    ForbiddenError,
    JanusClient,
    PreconditionFailedError,
    case_fields,
)

client = JanusClient(os.environ["JANUS_URL"])  # or JanusClient(url, api_prefix="/api/v1")
if os.environ.get("JANUS_API_TOKEN"):
    client.set_token(os.environ["JANUS_API_TOKEN"])
else:
    client.login(os.environ["JANUS_USER"], os.environ["JANUS_PASSWORD"], totp_code=os.environ.get("JANUS_TOTP"))

ov = client.get_overview()
print("assets:", ov["assets"], "readiness:", ov["readiness_score"])

created = client.create_case(
    "Weak TLS on edge proxy",
    priority="high",
    queue="triage",
    finding_ids=["finding-id"],
    idempotency_key="ticket-intake-edge-proxy-1",
)
try:
    fields = case_fields(created, status="in_progress")
    updated = client.update_case(created["case_id"], fields, if_match=created["etag"])
    print("case status:", updated["status"])
except PreconditionFailedError:
    # 412 precondition_failed: another writer updated the case first.
    print("case changed concurrently; re-fetch and retry")
except ForbiddenError as exc:
    # Scoped permission-group tokens or viewer role get 403.
    print("not permitted:", exc.code or exc.message)
```

`sdk/python/tests/smoke_live.py` is a reusable live-server smoke script that
exercises login, error codes, pagination, finding status, case idempotency and
ETags, and `/api/v1` against a reachable server (expects operator `op-sdk` and
viewer `view-sdk` with the seeded fixtures described in the script docstring).
`sdk/typescript/tests/smoke_live.mjs` is the equivalent live smoke script for
the TypeScript/JavaScript client (run with Node 18+; same operator/viewer
fixtures and environment variables).

## Ansible collection

The `janus.cryptobom` collection provides stdlib-only Ansible modules that use
the same HTTP API contract:

| Module | Purpose |
|---|---|
| `janus.cryptobom.janus_overview` | Read `/api/health` + `/api/overview`; optional `fail_below_readiness` gate. |
| `janus.cryptobom.janus_finding_status` | `PUT /api/findings/{id}/status` (check mode reports planned update). |
| `janus.cryptobom.janus_plugin` | Idempotent plugin registry management (`/api/fleet/plugins`), match by `plugin_id` or `name`/`version`, `state: present/absent`, check mode. |
| `janus.cryptobom.janus_agent_group` | Idempotent agent group management (`/api/fleet/groups`) with static/dynamic selectors, priority and profile; `state: present/absent`, check mode. |

Connection arguments are `url` (or `JANUS_URL`), `token` (or `JANUS_TOKEN`), or
`username`/`password` (+ optional `totp_code`) for login, plus optional
`api_prefix` and `timeout`. Install with
`ansible-galaxy collection install ./ansible/collections` or point
`ANSIBLE_COLLECTIONS_PATH` at `ansible/collections`.

The collection's unit suite exercises the stdlib API client and resource
helpers against a local HTTP server and runs without Ansible installed:

```bash
python3 -B -m unittest discover -s ansible/collections/ansible_collections/janus/cryptobom/tests/unit -v
```

## GitHub Action (Janus CI Gate)

`actions/janus-ci-gate/action.yml` is a composite action for workflow gates:

- `mode: scan` runs `scripts/janus-ci.sh` with `janus-agent` on the workspace
  (`fail-on` severity, `sarif-path`/`cbom-path` outputs).
- `mode: api` runs the stdlib-only `actions/janus-ci-gate/janus_ci_gate.py`
  against a Janus server (`url`/`token`, `severity`, `min-readiness`), failing
  when health is not `ok`, open findings exist at/above the threshold, or
  readiness is below the minimum; it writes a markdown step summary, JSON
  report and `findings-count`/`readiness-score`/`passed` outputs.

```yaml
- uses: Sean-Khorasani/Janus_CryptoBOM/actions/janus-ci-gate@main
  with:
    mode: api
    url: ${{ vars.JANUS_URL }}
    token: ${{ secrets.JANUS_API_TOKEN }}
    severity: high
    min-readiness: 80
```

See `actions/janus-ci-gate/README.md` for inputs/outputs and local unit tests.

## Terraform provider

The `janus/janus` provider in `terraform/provider` is built on
`terraform-plugin-sdk/v2` and talks to the same REST API (bearer token or
login, redirect refusal, status/code error diagnostics):

| Type | Kind | Purpose |
|---|---|---|
| `janus_overview` | data source | Reads `/api/health` and `/api/overview` (findings/readiness/histogram fields). |
| `janus_plugin` | resource | Manages tenant plugin registry entries (`/api/fleet/plugins`), exposes computed `health`, `agents_reporting`, `last_reported_at`; supports import by `plugin_id`. |
| `janus_agent_group` | resource | Manages tenant agent groups (`/api/fleet/groups`) with static/dynamic selectors, priority, enabled and profile binding; supports import by `group_id`. |

Build with `cd terraform/provider && go build -o terraform-provider-janus .`
and point Terraform CLI dev overrides at that directory (`janus/janus`). The
provider configuration accepts `url`/`JANUS_URL`, `token`/`JANUS_TOKEN`, or
`username`/`password`/`totp_code`, plus optional `api_prefix` and
`timeout_seconds`; see `terraform/provider/README.md` and
`terraform/provider/examples/basic/main.tf`. Run provider unit tests with
`cd terraform/provider && go test -mod=readonly -count=1 ./...` (wired into
`make test-sdks` and the CI server job; no Terraform CLI required).

## TypeScript / JavaScript quickstart

Import the single self-contained ES module (copy both files into your project
for TypeScript types):

```ts
import {
  JanusClient, ForbiddenError, PreconditionFailedError, caseFields,
} from "./janus_sdk.mjs";

const client = new JanusClient(process.env.JANUS_URL!); // or { apiPrefix: "/api/v1" }
if (process.env.JANUS_API_TOKEN) client.setToken(process.env.JANUS_API_TOKEN);
else await client.login(process.env.JANUS_USER!, process.env.JANUS_PASSWORD!, process.env.JANUS_TOTP);

const overview = await client.getOverview();
console.log("assets:", overview.assets, "readiness:", overview.readiness_score);

const created = await client.createCase({
  title: "Weak TLS on edge proxy",
  priority: "high",
  queue: "triage",
  findingIds: ["finding-id"],
  idempotencyKey: "ticket-intake-edge-proxy-1",
});
try {
  const fields = caseFields(created, { status: "in_progress" });
  const updated = await client.updateCase(created.case_id!, fields, { ifMatch: created.etag });
  console.log("case status:", updated.status);
} catch (err) {
  if (err instanceof PreconditionFailedError) {
    // 412 precondition_failed: another writer updated the case first.
  } else if (err instanceof ForbiddenError) {
    // Scoped permission-group tokens or viewer role get 403.
  }
}
```

## Supported operations

| Operation | Go method | Python method | TypeScript/JS method | Endpoint |
|---|---|---|---|---|
| Server health | `Health(ctx)` | `health()` | `health()` | `GET /api/health` |
| Login (JWT, optional TOTP) | `Login(ctx, u, pw, totp)` | `login(u, password, totp_code=...)` | `login(u, pw, totpCode?)` | `POST /api/auth/login` |
| MFA step-up token | `StepUp(ctx, pw, totp)` | `step_up(password, totp_code)` | `stepUp(password, code)` | `POST /api/auth/step-up` |
| Posture overview | `GetOverview(ctx)` | `get_overview()` | `getOverview()` | `GET /api/overview` |
| Assets page / iterator | `ListAssets(ctx, filter)` / `IterAssets(ctx, filter, yield)` | `list_assets(...)` / `iter_assets(page_size=..., ...)` | `listAssets(options)` / `iterAssets(options)` (async generator) | `GET /api/assets` |
| Findings page | `ListFindings(ctx, filter)` | `list_findings(...)` | `listFindings(options)` | `GET /api/findings` |
| Update finding status | `UpdateFindingStatus(ctx, id, status)` | `update_finding_status(id, status)` | `updateFindingStatus(id, status)` | `PUT /api/findings/{id}/status` |
| List cases | `ListCases(ctx, filter)` | `list_cases(...)` | `listCases(options)` | `GET /api/cases` |
| Create case | `CreateCase(ctx, input, idempotencyKey)` | `create_case(..., idempotency_key=...)` | `createCase({ ..., idempotencyKey })` | `POST /api/cases` |
| Get case (with ETag check) | `GetCase(ctx, id, ifNoneMatch)` | `get_case(id, if_none_match=...)` | `getCase(id, { ifNoneMatch })` | `GET /api/cases/{id}` |
| Replace case | `UpdateCase(ctx, id, input, ifMatch)` | `update_case(id, fields, if_match=...)` | `updateCase(id, fields, { ifMatch })` | `PUT /api/cases/{id}` |
| Enqueue migration | `EnqueueMigration(ctx, req, stepUpToken)` | `enqueue_migration(..., step_up_token=...)` | `enqueueMigration({ ..., stepUpToken })` | `POST /api/migrations/enqueue` |

Resource structs and query/filter types mirror the JSON fields in the server
responses (for example `finding_id`, `host_uuid`, `case_id`, `approval_status`).
`UpdateCase` / `update_case` follows the server's full-replacement `PUT`
semantics (`title`, `status`, `priority`, `queue` are required by the server);
use `Case.Input()` (Go) or `case_fields(case, **overrides)` (Python) after
`GetCase` / `get_case` to preserve existing fields.

## Behavior details and safety guarantees

- **Pagination:**
  - `ListAssets` / `list_assets` returns `Total` from `X-Total-Count` and
    `NextCursor` from `X-Next-Cursor` (`Page` in Python supports `len(page)`,
    iteration and indexing).
  - Keyset cursors are emitted by the server for the default sort order
    (`last_seen desc` for assets, `severity desc` for findings) when `limit`
    items are returned; pass `cursor` with `offset=0` (SDK iterators handle this
    automatically). Custom `sort`/`order` combinations use `offset` and return
    no `X-Next-Cursor`.
  - `IterAssets` / `iter_assets` / `iterAssets` follows `next_cursor` when present and falls
    back to `offset` otherwise. All clients detect a **non-advancing cursor**
    (server repeats the same cursor) and raise an error instead of looping
    forever.
  - Server page-size limits apply: `limit` on findings is capped at 500 by the
    server (SDK default 200); assets default 500 (server max 5000).
- **Idempotency and optimistic concurrency:**
  - `Idempotency-Key` is only attached to `CreateCase` / `create_case` / `createCase` when a
    non-empty key is provided. With a key, all clients treat the
    request as idempotent for retry purposes; without one, 5xx responses and
    transport errors are never retried on `POST`.
  - In-flight duplicate requests return `409`
    `code=idempotency_request_in_progress`; reusing a key with a different body
    or path returns `422` `code=idempotency_key_reused`.
  - `GetCase(ctx, id, etag)` / `get_case(id, if_none_match=etag)` sends
    `If-None-Match`: on `304` Go returns `notModified=true, case=nil, err=nil`
    and Python returns `None`. On `200`, `etag` is populated from the response
    `ETag` header when present.
  - `If-Match` on `UpdateCase` / `update_case` returns `412` with
    `code=precondition_failed` on mismatch.
- **Migrations, maintenance windows and m-of-n approval holds:**
  - Keep `dry_run=true` (the default in Python; pass `DryRun: true` explicitly in
    Go because Go bool zero-value is `false`) for dry-run previews, which never
    require step-up and are never blocked by maintenance windows or m-of-n
    approval policies.
  - Active commands (`dry_run=false`) require an `X-Janus-Step-Up` token when MFA
    step-up is enforced: mint one via `StepUp` / `step_up` (requires local user
    with TOTP enabled) or `POST /api/auth/step-up`, and pass it to
    `EnqueueMigration` / `enqueue_migration`. Missing/invalid step-up returns
    `403` `code=step_up_required`.
  - Active commands can also be refused with `409`
    `code=migration_blackout_window` or `code=outside_maintenance_window` by the
    tenant window policy, or fail closed with `503` when window/policy lookups
    fail.
  - When a tenant m-of-n approval policy applies, active commands are accepted
    (`202`) with `approval_status="pending"` (Go `ApprovalStatus` from
    `X-Janus-Approval-Status`) and are **not delivered to agents** until enough
    distinct admins approve them via `/api/migrations/approvals`. Check this
    field rather than assuming acceptance equals immediate agent delivery.
- **Finding statuses:** use only `open`, `accepted_risk`, `false_positive`,
  `remediated`. Any other value (including legacy hyphenated spellings) returns
  `400`; the server derives `updated_by` from the authenticated session and
  ignores client-supplied actor fields.

## Errors, timeouts and retries

Go methods return `error` values of type `*janusclient.Error` (inspect with
`errors.As`, or check status with `janusclient.IsStatus(err, code)`):

| Field | Meaning |
|---|---|
| `StatusCode` | HTTP status code, or `0` for transport errors before an HTTP response |
| `Code` | Machine-readable error `code` from JSON bodies (e.g. `precondition_failed`, `step_up_required`), empty when the body is plain text |
| `Message` | Parsed `error` field or trimmed plain-text message (handles `http.Error` bodies such as `"forbidden: admin role required"`) |
| `Body` | Truncated raw response body (at most 4 KiB) for diagnostics |

TypeScript/JavaScript throws subclasses of `JanusError` (all carry `.status`,
`.code`, `.body`, `.message`, plus `.retryAfter` on `RateLimitError`):
`AuthenticationError`, `ForbiddenError`, `NotFoundError`, `ConflictError`,
`PreconditionFailedError`, `UnprocessableEntityError`, `RateLimitError`,
`ServerError`; transport failures after retries carry `status = 0`. Options
include `timeoutMs`, `maxRetries`, `userAgent`, `maxResponseBytes`, injectable
`fetchImpl`/`sleep`, and `token`/`apiPrefix`; invalid base URLs or identifiers
with slashes/control characters throw `Error` before any network call.

Python raises subclasses of `JanusError` (all carry `.status`, `.code`,
`.message`, `.body`):

- `AuthenticationError` (`401`), `ForbiddenError` (`403`), `NotFoundError`
  (`404`), `ConflictError` (`409`), `PreconditionFailedError` (`412`),
  `UnprocessableEntityError` (`422`), `RateLimitError` (`429`, also exposes
  `.retry_after` as a float or `None`), `ServerError` (`5xx`).
- Other HTTP error codes raise `JanusError` directly; transport failures after
  retries raise `JanusError` with `status == 0`.
- `ValueError` is raised client-side for invalid base URLs, `api_prefix` values
  or identifiers containing slashes/control characters (before any network
  call).

Shared retry and safety rules:

- Retries: up to `max_retries` attempts (default `2`, i.e. 3 attempts total;
  configure with `WithMaxRetries` in Go or `max_retries` in Python).
  - `429 Too Many Requests` is retried for all methods.
  - `502`, `503`, `504` and transient connection/timeout errors are retried only
    for `GET`/`HEAD` or requests explicitly marked idempotent (calls carrying an
    `Idempotency-Key`, read-only iterators, and HTTP-idempotent finding status
    `PUT` updates).
- Backoff: honors `Retry-After` (seconds or HTTP date, clamped to `[0, 10s]`),
  otherwise exponential backoff `0.2s * 2^attempt` capped at `2s`. Context
  cancellation/deadline aborts retry sleeps immediately in Go; Python callers
  control timeout via `timeout` (default 30s) and can inject `sleep` in tests.
- Redirects: Python's client refuses HTTP redirects (returns a `JanusError` with
  the 3xx status) so bearer tokens are never forwarded to a redirect target.
  Go's default `http.Client` policy already strips `Authorization` on
  cross-domain redirects; pass a custom `WithHTTPClient` whose `CheckRedirect`
  returns `http.ErrUseLastResponse` to refuse redirects entirely (matching
  Python's behavior). Responses larger than 32 MiB are rejected.

## Running the tests

From a repository checkout:

```bash
# Go SDK unit tests and examples (from server/)
cd server && go test -count=1 ./pkg/janusclient/... && cd ..

# Python SDK unit tests (standard library unittest, Python 3.9+)
python3 -B -m unittest discover -s sdk/python/tests -v

# TypeScript/JavaScript SDK unit tests (Node 18+, built-in node:test)
node --test sdk/typescript/tests/*.test.mjs

# Ansible collection unit tests (stdlib only; no Ansible required)
python3 -B -m unittest discover -s ansible/collections/ansible_collections/janus/cryptobom/tests/unit -v

# All three SDKs end-to-end against the real Go server stack
# (Python and TypeScript live smoke steps run when their runtimes are on PATH)
cd server && go test -count=1 -run "SDK" ./internal/httpapi/... && cd ..

# Or via the Makefile convenience target
make test-sdks
```

On Windows (or environments without `python3`/`node` on PATH), the cross-language
tests locate a working `python`/`python3` (3.x) or Node 18+ runtime
automatically and skip only when no working runtime exists. CI runs the Python
and TypeScript unit suites in the `Docs, OpenAPI and proto drift` job and the
Go + cross-language contract tests (including the Python and TypeScript live
smoke scripts) in the Go `server` and `Linux Gate` test jobs.
