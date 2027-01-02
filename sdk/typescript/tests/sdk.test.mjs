import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {
  JanusClient, JanusError, AuthenticationError, ForbiddenError, NotFoundError,
  ConflictError, PreconditionFailedError, UnprocessableEntityError, RateLimitError,
  ServerError, caseFields, parseRetryAfter,
} from "../janus_sdk.mjs";

async function startServer(handler) {
  const requests = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const raw = Buffer.concat(chunks).toString("utf8");
    const url = new URL(req.url, "http://127.0.0.1");
    const record = {
      method: req.method,
      path: url.pathname,
      query: url.search,
      headers: req.headers,
      body: raw ? JSON.parse(raw) : null,
    };
    requests.push(record);
    const out = await handler(record) || { status: 200, body: {} };
    const headers = { ...(out.headers || {}) };
    let body = out.body;
    if (body === undefined || body === null) body = "";
    if (typeof body !== "string" && !Buffer.isBuffer(body)) {
      body = JSON.stringify(body);
      headers["Content-Type"] ||= "application/json";
    }
    res.writeHead(out.status || 200, headers);
    if (out.status !== 304 && req.method !== "HEAD") res.end(body);
    else res.end();
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  return {
    url: `http://127.0.0.1:${address.port}`,
    requests,
    close: () => new Promise(resolve => server.close(resolve)),
  };
}

function makeClient(url, handler, options = {}) {
  const sleeps = [];
  const client = new JanusClient(url, {
    sleep: async ms => { sleeps.push(ms); }, ...options,
  });
  return { client, sleeps };
}

test("base URL normalization and validation", async () => {
  const srv = await startServer(rec => ({ status: 200, body: { status: "ok", path: rec.path } }));
  try {
    for (const [base, apiPrefix, expected] of [
      [srv.url, null, "/api/health"],
      [srv.url + "/", null, "/api/health"],
      [srv.url + "/api", null, "/api/health"],
      [srv.url + "/api/v1", null, "/api/v1/health"],
      [srv.url + "/api/v1", "/api", "/api/health"],
      [srv.url, "/api/v1", "/api/v1/health"],
      [srv.url, "api/v1/", "/api/v1/health"],
    ]) {
      const { client } = makeClient(base, null, { apiPrefix });
      const out = await client.health();
      assert.equal(out.path, expected, base);
    }
    for (const bad of ["", "ftp://example.test", "not-a-url", srv.url + "?a=1", srv.url + "#f"]) {
      assert.throws(() => new JanusClient(bad), Error, bad);
    }
    assert.throws(() => new JanusClient(srv.url, { apiPrefix: "/" }), Error);
  } finally {
    await srv.close();
  }
});

test("login, step-up and bearer authentication", async () => {
  const srv = await startServer(rec => {
    if (rec.path === "/api/auth/login") return { status: 200, body: { token: "jwt-1", role: "admin" } };
    if (rec.path === "/api/auth/step-up") return { status: 200, body: { step_up_token: "step-1" } };
    return { status: 200, body: { ok: true } };
  });
  try {
    const { client } = makeClient(srv.url, null);
    const login = await client.login("alice", "pw", "123456");
    assert.equal(login.token, "jwt-1");
    assert.equal(srv.requests[0].body.totp_code, "123456");
    assert.equal(srv.requests[0].headers.authorization, undefined);
    assert.equal(await client.stepUp("pw", "654321"), "step-1");
    assert.equal(srv.requests[1].headers.authorization, "Bearer jwt-1");
    assert.deepEqual(srv.requests[1].body, { password: "pw", code: "654321" });
    await client.getOverview();
    assert.equal(srv.requests[2].headers.authorization, "Bearer jwt-1");
    client.setToken(null);
    await client.health();
    assert.equal(srv.requests[3].headers.authorization, undefined);
  } finally {
    await srv.close();
  }
});

test("asset pagination, cursor iteration and non-advancing cursor guard", async () => {
  let mode = "normal";
  const srv = await startServer(rec => {
    const cursor = new URLSearchParams(rec.query.slice(1)).get("cursor");
    if (mode === "stuck") {
      return { status: 200, headers: { "X-Total-Count": "4", "X-Next-Cursor": "same" }, body: [{ host_uuid: "h1" }] };
    }
    if (!cursor) return { status: 200, headers: { "X-Total-Count": "3", "X-Next-Cursor": "c2" }, body: [{ host_uuid: "h1" }, { host_uuid: "h2" }] };
    return { status: 200, headers: { "X-Total-Count": "3" }, body: [{ host_uuid: "h3" }] };
  });
  try {
    const { client } = makeClient(srv.url, null);
    const page = await client.listAssets({ limit: 2, search: "web", osName: "linux", status: "online", offset: 0 });
    assert.equal(page.total, 3);
    assert.equal(page.nextCursor, "c2");
    assert.equal(page.items.length, 2);
    const query = new URLSearchParams(srv.requests[0].query.slice(1));
    assert.equal(query.get("os_name"), "linux");
    assert.equal(query.get("search"), "web");
    assert.equal(query.get("limit"), "2");
    const hosts = [];
    for await (const asset of client.iterAssets({ limit: 2 })) hosts.push(asset.host_uuid);
    assert.deepEqual(hosts, ["h1", "h2", "h3"]);
    mode = "stuck";
    await assert.rejects(async () => {
      for await (const _asset of client.iterAssets({ limit: 1 })) { /* consume */ }
    }, /non-advancing pagination cursor/);
  } finally {
    await srv.close();
  }
});

test("findings, cases, ETags, optimistic concurrency and idempotency", async () => {
  const srv = await startServer(rec => {
    if (rec.path === "/api/findings" && rec.method === "GET") {
      return { status: 200, headers: { "X-Total-Count": "1" }, body: [{ finding_id: "f1" }] };
    }
    if (rec.path === "/api/findings/f1/status") return { status: 200, body: { finding_id: "f1", status: rec.body.status } };
    if (rec.path === "/api/cases" && rec.method === "POST") {
      return { status: 201, headers: { ETag: '"e1"' }, body: { case_id: "case-1", etag: '"e1"', ...rec.body } };
    }
    if (rec.path === "/api/cases" && rec.method === "GET") return { status: 200, body: [{ case_id: "case-1" }] };
    if (rec.path === "/api/cases/case-1" && rec.method === "GET") {
      if (rec.headers["if-none-match"] === '"e1"') return { status: 304 };
      return { status: 200, headers: { ETag: '"e2"' }, body: { case_id: "case-1", title: "x", status: "new", priority: "high", queue: "triage", finding_ids: ["f1"], etag: '"ignored"' } };
    }
    if (rec.path === "/api/cases/case-1" && rec.method === "PUT") {
      if (rec.headers["if-match"] !== '"e2"') return { status: 412, body: { error: "precondition failed", code: "precondition_failed" } };
      return { status: 200, headers: { ETag: '"e3"' }, body: { case_id: "case-1", ...rec.body } };
    }
    return { status: 404, body: { error: "not found" } };
  });
  try {
    const { client, sleeps } = makeClient(srv.url, null);
    const findings = await client.listFindings({ limit: 10, severityGte: 4, minConfidence: 0.5, status: "open" });
    assert.equal(findings.total, 1);
    const q = new URLSearchParams(srv.requests[0].query.slice(1));
    assert.equal(q.get("severity_gte"), "4");
    assert.equal(q.get("min_confidence"), "0.5");
    await client.updateFindingStatus("f1", "remediated");
    assert.deepEqual(srv.requests[1].body, { status: "remediated" });
    await assert.rejects(() => client.updateFindingStatus("bad/id", "open"), /finding_id must be non-empty/);

    const created = await client.createCase({
      title: "Weak TLS", summary: "edge", priority: "high", queue: "triage",
      findingIds: ["f1"], idempotencyKey: "key-1",
    });
    assert.equal(srv.requests[2].headers["idempotency-key"], "key-1");
    assert.equal(srv.requests[2].body.finding_ids[0], "f1");
    assert.equal(created.etag, '"e1"');
    assert.equal((await client.listCases({ overdue: true, q: "tls" })).length, 1);
    const qq = new URLSearchParams(srv.requests[3].query.slice(1));
    assert.equal(qq.get("overdue"), "true");
    assert.equal(qq.get("q"), "tls");
    assert.equal(await client.getCase("case-1", { ifNoneMatch: '"e1"' }), null);
    const fetched = await client.getCase("case-1");
    assert.equal(fetched.etag, '"e2"');
    const fields = caseFields(fetched, { status: "in_progress" });
    assert.equal(fields.status, "in_progress");
    assert.deepEqual(fields.finding_ids, ["f1"]);
    await assert.rejects(() => client.updateCase("case-1", fields, { ifMatch: '"stale"' }), PreconditionFailedError);
    const updated = await client.updateCase("case-1", fields, { ifMatch: '"e2"' });
    assert.equal(updated.etag, '"e3"');
    assert.equal(updated.status, "in_progress");
    assert.equal(sleeps.length, 0);

    // Extra create with an idempotency key succeeds normally.
    const retry = await client.createCase({ title: "retry", idempotencyKey: "key-2" });
    assert.equal(retry.case_id, "case-1");
  } finally {
    await srv.close();
  }
});

test("errors, retries, Retry-After and redirect refusal", async () => {
  let calls = 0;
  let failPost = 0;
  let findingStatusCalls = 0;
  const srv = await startServer(rec => {
    if (rec.path === "/api/health") return { status: 200, body: { ok: true } };
    if (rec.path === "/api/overview") {
      if (rec.headers.authorization === "Bearer bad") {
        return { status: 401, body: { error: "bad token", code: "unauthorized" } };
      }
      calls++;
      if (calls === 1) return { status: 503, headers: { "Retry-After": "0.5" }, body: "busy" };
      return { status: 200, body: { assets: 1 } };
    }
    if (rec.path === "/api/findings/f1/status") {
      return { status: 429, headers: { "Retry-After": "1" }, body: { error: "slow down", code: "rate_limited" } };
    }
    if (rec.path === "/api/findings/f2/status") {
      findingStatusCalls++;
      if (findingStatusCalls === 1) return { status: 503, body: "busy" };
      return { status: 200, body: { finding_id: "f2", status: "open" } };
    }
    if (rec.path === "/api/cases" && rec.method === "POST") {
      failPost++;
      if (failPost === 1) return { status: 503, body: "down" };
      return { status: 201, body: { case_id: "c" } };
    }
    if (rec.path === "/api/redirect") return { status: 302, headers: { Location: "/api/health" } };
    if (calls === 3) return { status: 401, body: { error: "bad token", code: "unauthorized" } };
    return { status: 400, body: "bad" };
  });
  try {
    const { client, sleeps } = makeClient(srv.url, null);
    // GET 503 retried and honors Retry-After seconds.
    assert.deepEqual(await client.getOverview(), { assets: 1 });
    assert.equal(sleeps[0], 500);
    // 429 is retried for all methods then raises RateLimitError with retryAfter.
    await assert.rejects(async () => {
      const c2 = new JanusClient(srv.url, { sleep: async ms => sleeps.push(ms), maxRetries: 1 });
      await c2.updateFindingStatus("f1", "open");
    }, err => err instanceof RateLimitError && err.status === 429 && err.code === "rate_limited" && err.retryAfter === 1);
    // Idempotent PUT finding-status updates retry transient 503 responses.
    const findingUpdated = await client.updateFindingStatus("f2", "open");
    assert.equal(findingUpdated.finding_id, "f2");
    assert.equal(findingStatusCalls, 2);
    // POST without idempotency is not retried on 503.
    await assert.rejects(() => client.createCase({ title: "x" }), ServerError);
    const before = failPost;
    // POST with idempotency key is retried.
    const retried = await (async () => {
      failPost = 1;
      return client.createCase({ title: "x", idempotencyKey: "retry-key" });
    })();
    assert.equal(retried.case_id, "c");
    assert.equal(failPost, 2);
    assert.equal(before, 1);

    // Error mapping for unauthorized responses.
    const c3 = new JanusClient(srv.url, { token: "bad" });
    await assert.rejects(() => c3.getOverview(), err => err instanceof AuthenticationError && err.status === 401 && err.code === "unauthorized");
    // Redirect is refused (manual) and exposed as an error status, not followed.
    const beforeRedirect = srv.requests.length;
    const c4 = new JanusClient(srv.url);
    try {
      await c4._request("GET", "/redirect", { expected: [200] });
      assert.fail("redirect should fail");
    } catch (err) {
      assert.equal(err.status, 302);
    }
    assert.equal(srv.requests.length, beforeRedirect + 1);

    // fetch transport failure retried for GET then raises status 0.
    let attempts = 0;
    const sleeps2 = [];
    const flaky = new JanusClient(srv.url, {
      maxRetries: 2,
      sleep: async ms => { sleeps2.push(ms); },
      fetchImpl: async () => { attempts++; throw new Error("network down"); },
    });
    await assert.rejects(() => flaky.health(), err => err instanceof JanusError && err.status === 0);
    assert.equal(attempts, 3);
    assert.equal(sleeps2.length, 2);
    assert.equal(parseRetryAfter({ "Retry-After": "2" }), 2);
    assert.equal(parseRetryAfter({ "Retry-After": "99" }), 10);
  } finally {
    await srv.close();
  }
});

test("error classes and migration enqueue headers", async () => {
  const statusByPath = {
    "/api/health": 401, "/api/overview": 403, "/api/cases/missing": 404,
    "/api/cases/conflict": 409, "/api/cases/stale": 422, "/api/migrations/enqueue": 202,
  };
  const seen = [];
  const srv = await startServer(rec => {
    seen.push(rec);
    if (rec.path === "/api/migrations/enqueue") {
      return {
        status: 202, headers: { "X-Janus-Approval-Status": "pending" },
        body: { command_id: "cmd-1", dry_run: rec.body.dry_run },
      };
    }
    return { status: statusByPath[rec.path] || 500, body: { error: "err", code: "c" } };
  });
  try {
    const { client } = makeClient(srv.url, null);
    await assert.rejects(() => client.health(), AuthenticationError);
    await assert.rejects(() => client.getOverview(), ForbiddenError);
    await assert.rejects(() => client.getCase("missing"), NotFoundError);
    await assert.rejects(() => client.getCase("conflict"), ConflictError);
    await assert.rejects(() => client.getCase("stale"), UnprocessableEntityError);
    const result = await client.enqueueMigration({
      hostUuid: "h1", targetService: "nginx", migrationProfile: "hybrid",
      configPath: "/etc/nginx/nginx.conf", stepUpToken: "step-token",
    });
    assert.equal(result.command_id, "cmd-1");
    assert.equal(result.approval_status, "pending");
    assert.equal(result.dry_run, true);
    const body = seen[seen.length - 1].body;
    assert.equal(body.host_uuid, "h1");
    assert.equal(body.dry_run, true);
    assert.equal(seen[seen.length - 1].headers["x-janus-step-up"], "step-token");
  } finally {
    await srv.close();
  }
});
