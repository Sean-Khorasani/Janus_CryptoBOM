// Live smoke script for the TypeScript/JavaScript SDK against a running Janus
// server API.
//
// Usage:
//   JANUS_SMOKE_OP_PASS=... JANUS_SMOKE_VIEW_PASS=... \
//     node sdk/typescript/tests/smoke_live.mjs http://127.0.0.1:8080
//
// The target server must have operator user `op-sdk` and viewer `view-sdk` in
// tenant `tenant-a` with assets host-1..host-3 and findings finding-1/finding-2
// (see TestTypeScriptSDKAgainstRealServerStack in
// server/internal/httpapi/sdk_contract_test.go).

import assert from "node:assert/strict";
import {
  JanusClient,
  JanusError,
  AuthenticationError,
  ForbiddenError,
  NotFoundError,
  PreconditionFailedError,
  caseFields,
} from "../janus_sdk.mjs";

async function expectError(Type, fn, status) {
  try {
    await fn();
  } catch (err) {
    assert.ok(err instanceof Type, `expected ${Type.name}, got ${err?.name}: ${err}`);
    assert.equal(err.status, status, `expected status ${status}, got ${err.status}: ${err}`);
    return err;
  }
  throw new Error(`expected ${Type.name} with status ${status}`);
}

async function main() {
  const baseURL = process.argv[2];
  if (!baseURL) throw new Error("usage: smoke_live.mjs <base_url>");
  const opPass = process.env.JANUS_SMOKE_OP_PASS;
  const viewPass = process.env.JANUS_SMOKE_VIEW_PASS;
  if (!opPass || !viewPass) throw new Error("missing JANUS_SMOKE_OP_PASS/JANUS_SMOKE_VIEW_PASS");

  const c = new JanusClient(baseURL);
  assert.equal((await c.health()).status, "ok");
  await expectError(AuthenticationError, () => c.getOverview(), 401);
  await expectError(AuthenticationError, () => c.login("op-sdk", "wrong-password"), 401);
  assert.equal((await c.login("op-sdk", opPass)).role, "operator");

  const overview = await c.getOverview();
  assert.equal(overview.assets, 3);
  assert.equal(overview.readiness_score, 78);

  const page = await c.listAssets({ limit: 2 });
  assert.equal(page.total, 3);
  assert.equal(page.items.length, 2);
  const hosts = [];
  for await (const asset of c.iterAssets({ limit: 1 })) hosts.push(asset.host_uuid);
  hosts.sort();
  assert.deepEqual(hosts, ["host-1", "host-2", "host-3"]);

  const openFindings = await c.listFindings({ status: "open" });
  assert.ok(openFindings.items.some(f => f.finding_id === "finding-1"));

  const invalid = await expectError(JanusError, () => c.updateFindingStatus("finding-1", "not-a-status"), 400);
  assert.equal(invalid.status, 400);
  const updatedFinding = await c.updateFindingStatus("finding-1", "remediated");
  assert.equal(updatedFinding.status, "remediated");
  assert.equal(updatedFinding.updated_by, "op-sdk");
  await expectError(NotFoundError, () => c.updateFindingStatus("foreign-f", "open"), 404);

  const v = new JanusClient(baseURL);
  await v.login("view-sdk", viewPass);
  await expectError(ForbiddenError, () => v.updateFindingStatus("finding-1", "open"), 403);
  await expectError(ForbiddenError, () => v.createCase({ title: "Viewer case", priority: "low", queue: "triage" }), 403);

  // Use finding-2 and a TS-specific idempotency key so repeated runs stay independent.
  const caseInput = {
    title: "TS SDK case",
    summary: "from typescript",
    priority: "high",
    queue: "triage",
    findingIds: ["finding-2"],
    idempotencyKey: "ts-sdk-case-key-1",
  };
  const created1 = await c.createCase(caseInput);
  const created2 = await c.createCase(caseInput);
  assert.equal(created1.case_id, created2.case_id);

  const got = await c.getCase(created1.case_id);
  assert.ok(got && got.etag);
  assert.equal(await c.getCase(got.case_id, { ifNoneMatch: got.etag }), null);

  const fields = caseFields(got, { status: "in_progress" });
  await expectError(
    PreconditionFailedError,
    () => c.updateCase(got.case_id, fields, { ifMatch: '"stale-etag"' }),
    412,
  );
  const updatedCase = await c.updateCase(got.case_id, fields, { ifMatch: got.etag });
  assert.equal(updatedCase.status, "in_progress");
  assert.notEqual(updatedCase.etag, got.etag);

  const dry = await c.enqueueMigration({
    hostUuid: "host-1",
    targetService: "nginx",
    migrationProfile: "pqc",
    configPath: "/etc/nginx/nginx.conf",
    dryRun: true,
  });
  assert.equal(dry.approval_status, "not_required");
  const stepUp = await expectError(
    ForbiddenError,
    () => c.enqueueMigration({
      hostUuid: "host-1",
      targetService: "nginx",
      migrationProfile: "pqc",
      configPath: "/etc/nginx/nginx.conf",
      dryRun: false,
    }),
    403,
  );
  assert.equal(stepUp.code, "step_up_required");

  // Versioned /api/v1 alias works through the same client with apiPrefix.
  const v1 = new JanusClient(baseURL, { apiPrefix: "/api/v1" });
  await v1.login("op-sdk", opPass);
  assert.equal((await v1.getOverview()).assets, 3);

  console.log("TS_SDK_SMOKE_OK");
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
