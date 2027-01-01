import { expect, test } from "@playwright/test";

test("Cases tab sends idempotency keys on create and If-Match preconditions on mutations", async ({ page }) => {
  const cases: Array<Record<string, unknown>> = [
    {
      case_id: "case-1",
      tenant_id: "default",
      title: "Existing case",
      summary: "Optimistic concurrency test",
      status: "new",
      priority: "high",
      queue: "triage",
      assignee: "alice",
      overdue: false,
      finding_ids: [],
      etag: '"etag-v1"',
      created_by: "alice",
      updated_by: "alice",
      created_at: "2027-01-10T00:00:00Z",
      updated_at: "2027-01-10T00:00:00Z",
    },
  ];
  const idemKeys: string[] = [];
  const ifMatchHeaders: Array<{ method: string; value: string | null }> = [];
  let createAttempts = 0;
  let listLoads = 0;

  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    const method = request.method();
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/cases/sla-policies") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/cases/approval-policy") return route.fulfill({ status: 200, json: { required_approvals: 1, configured: false } });
    if (path === "/api/cases/assignment-rules") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/cases" && method === "GET") {
      listLoads++;
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(cases.length) }, json: cases });
    }
    if (path === "/api/cases" && method === "POST") {
      createAttempts++;
      idemKeys.push(request.headers()["idempotency-key"] || "");
      if (createAttempts === 1) {
        return route.fulfill({ status: 503, json: { error: "temporary backend unavailable" } });
      }
      const body = request.postDataJSON() as Record<string, unknown>;
      const saved = {
        ...body,
        case_id: "case-created",
        tenant_id: "default",
        overdue: false,
        finding_ids: body.finding_ids || [],
        etag: '"created-etag"',
        created_by: "admin",
        updated_by: "admin",
        created_at: "2027-01-12T10:00:00Z",
        updated_at: "2027-01-12T10:00:00Z",
      };
      cases.push(saved);
      return route.fulfill({ status: 201, headers: { ETag: '"created-etag"' }, json: saved });
    }
    if (path.startsWith("/api/cases/") && method === "PUT") {
      const id = decodeURIComponent(path.slice("/api/cases/".length));
      const entry = cases.find(item => item.case_id === id);
      if (!entry) return route.fulfill({ status: 404, json: { error: "case not found" } });
      const ifMatch = request.headers()["if-match"] || null;
      ifMatchHeaders.push({ method, value: ifMatch });
      if (ifMatch && ifMatch !== String(entry.etag)) {
        return route.fulfill({ status: 412, headers: { ETag: String(entry.etag) }, json: { error: "case precondition failed: If-Match does not match current ETag", code: "precondition_failed" } });
      }
      const body = request.postDataJSON() as Record<string, unknown>;
      Object.assign(entry, body, { updated_at: "2027-01-12T11:00:00Z" });
      return route.fulfill({ status: 200, headers: { ETag: String(entry.etag) }, json: entry });
    }
    if (path.startsWith("/api/cases/") && method === "DELETE") {
      const id = decodeURIComponent(path.slice("/api/cases/".length));
      const idx = cases.findIndex(item => item.case_id === id);
      if (idx < 0) return route.fulfill({ status: 404, json: { error: "case not found" } });
      const ifMatch = request.headers()["if-match"] || null;
      ifMatchHeaders.push({ method, value: ifMatch });
      if (ifMatch && ifMatch !== String(cases[idx].etag)) {
        return route.fulfill({ status: 412, json: { error: "case precondition failed" } });
      }
      cases.splice(idx, 1);
      return route.fulfill({ status: 200, json: { deleted: true, case_id: id } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());
  await expect(page.getByRole("heading", { name: "SOC Cases" })).toBeVisible();

  // Create fails once with 503, retry reuses the exact same Idempotency-Key.
  await page.getByLabel("Case title").fill("Idempotent new case");
  await page.getByRole("button", { name: "Create case" }).click();
  await expect(page.getByText(/Save failed: temporary backend unavailable/)).toBeVisible();
  await page.getByRole("button", { name: "Create case" }).click();
  await expect(page.getByText('Case "Idempotent new case" created.')).toBeVisible();
  expect(idemKeys).toHaveLength(2);
  expect(idemKeys[0]).toBeTruthy();
  expect(idemKeys[1]).toBe(idemKeys[0]);

  // A fresh form gets a new Idempotency-Key.
  await page.getByLabel("Case title").fill("Another case");
  await page.getByRole("button", { name: "Create case" }).click();
  await expect(page.getByText('Case "Another case" created.')).toBeVisible();
  expect(idemKeys).toHaveLength(3);
  expect(idemKeys[2]).toBeTruthy();
  expect(idemKeys[2]).not.toBe(idemKeys[0]);

  // Edit sends If-Match: etag-v1; external bump to etag-v2 triggers 412 and list reload.
  await page.getByRole("button", { name: "Edit case Existing case" }).click();
  cases[0].etag = '"etag-v2"';
  cases[0].title = "Changed externally";
  const loadsBeforeConflict = listLoads;
  await page.getByLabel("Case title").fill("Conflicting edit");
  await page.getByRole("button", { name: "Update case" }).click();
  await expect(page.getByText(/case changed elsewhere; latest cases reloaded/)).toBeVisible();
  expect(ifMatchHeaders[0]).toEqual({ method: "PUT", value: '"etag-v1"' });
  expect(listLoads).toBeGreaterThan(loadsBeforeConflict);
  await expect(page.getByTestId("case-case-1")).toContainText("Changed externally");
});
