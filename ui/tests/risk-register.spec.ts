import { expect, test } from "@playwright/test";

test("Analytics manages risk register entries and statuses", async ({ page }) => {
  const entries = [
    {
      entry_id: "risk-1",
      tenant_id: "default",
      title: "RSA-1024 signing key",
      description: "Legacy key in payment gateway",
      category: "cryptographic",
      owner: "alice",
      status: "open",
      likelihood: 4,
      impact: 5,
      score: 20,
      treatment: "Rotate to ML-DSA",
      asset_ref: "host-1",
      finding_id: "f-1",
      review_due_at: "2027-06-01T00:00:00Z",
      created_by: "alice",
      updated_by: "alice",
      created_at: "2027-01-10T00:00:00Z",
      updated_at: "2027-01-10T00:00:00Z",
    },
  ];
  const captured: Record<string, unknown> = {};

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
    if (path === "/api/analytics/trends") {
      return route.fulfill({ status: 200, json: { tenant_id: "default", days: 30, points: [], deltas: null } });
    }
    if (path === "/api/analytics/mitigation-windows") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/reports/schedules") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/risk-register" && method === "GET") {
      return route.fulfill({ status: 200, json: entries });
    }
    if (path === "/api/risk-register" && method === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      captured.create = body;
      const likelihood = Number(body.likelihood);
      const impact = Number(body.impact);
      const saved = {
        entry_id: "risk-2",
        tenant_id: "default",
        title: String(body.title),
        description: String(body.description || ""),
        category: String(body.category || ""),
        owner: String(body.owner || ""),
        status: "open",
        likelihood,
        impact,
        score: likelihood * impact,
        treatment: String(body.treatment || ""),
        asset_ref: String(body.asset_ref || ""),
        finding_id: String(body.finding_id || ""),
        review_due_at: body.review_due_at ? String(body.review_due_at) : undefined,
        created_by: "admin",
        updated_by: "admin",
        created_at: "2027-01-21T00:00:00Z",
        updated_at: "2027-01-21T00:00:00Z",
      };
      entries.push(saved);
      return route.fulfill({ status: 201, json: saved });
    }
    if (path.startsWith("/api/risk-register/") && method === "PUT") {
      const id = path.slice("/api/risk-register/".length);
      const body = request.postDataJSON() as Record<string, unknown>;
      const entry = entries.find(item => item.entry_id === id);
      if (!entry) return route.fulfill({ status: 404, json: { error: "risk register entry not found" } });
      captured.update = { id, ...body };
      entry.title = String(body.title);
      entry.status = String(body.status);
      entry.likelihood = Number(body.likelihood);
      entry.impact = Number(body.impact);
      entry.score = entry.likelihood * entry.impact;
      entry.updated_by = "admin";
      return route.fulfill({ status: 200, json: entry });
    }
    if (path.startsWith("/api/risk-register/") && method === "DELETE") {
      const id = path.slice("/api/risk-register/".length);
      captured.delete = id;
      const index = entries.findIndex(item => item.entry_id === id);
      if (index >= 0) entries.splice(index, 1);
      return route.fulfill({ status: 200, json: { deleted: true, entry_id: id } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-analytics") !== null);
  await page.evaluate(() => document.getElementById("tab-analytics")?.click());

  await expect(page.getByRole("heading", { name: "Risk Register" })).toBeVisible();
  const table = page.getByRole("table", { name: "Risk register" });
  await expect(table).toContainText("RSA-1024 signing key");
  await expect(page.getByTestId("risk-score-risk-1")).toHaveText("20");

  await page.getByLabel("Risk title").fill("Weak TLS listener");
  await page.getByLabel("Risk category").fill("cryptographic");
  await page.getByLabel("Risk owner").fill("bob");
  await page.getByLabel("Risk likelihood").selectOption("3");
  await page.getByLabel("Risk impact").selectOption("4");
  await page.getByLabel("Risk description").fill("TLS 1.1 still enabled on edge");
  await page.getByLabel("Risk treatment").fill("Disable TLS 1.1");
  await page.getByLabel("Risk asset ref").fill("edge-nyc");
  await page.getByLabel("Risk review due").fill("2030-06-01T09:00");
  await page.getByRole("button", { name: "Add risk" }).click();

  await expect(page.getByText('Risk "Weak TLS listener" added with score 12.')).toBeVisible();
  await expect(table).toContainText("Weak TLS listener");
  await expect(page.getByTestId("risk-score-risk-2")).toHaveText("12");
  expect(captured.create).toMatchObject({
    title: "Weak TLS listener",
    category: "cryptographic",
    owner: "bob",
    likelihood: 3,
    impact: 4,
    description: "TLS 1.1 still enabled on edge",
    treatment: "Disable TLS 1.1",
    asset_ref: "edge-nyc",
  });
  expect(Date.parse(String((captured.create as Record<string, unknown>).review_due_at))).toBeGreaterThan(Date.now());

  await page.getByLabel("Risk status for Weak TLS listener").selectOption("mitigated");
  await expect(page.getByText('Risk "Weak TLS listener" marked mitigated.')).toBeVisible();
  expect(captured.update).toMatchObject({ id: "risk-2", status: "mitigated", title: "Weak TLS listener" });
  await expect(page.getByLabel("Risk status for Weak TLS listener")).toHaveValue("mitigated");

  await page.getByRole("button", { name: "Delete risk Weak TLS listener" }).click();
  await expect(page.getByText('Risk "Weak TLS listener" deleted.')).toBeVisible();
  await expect(table).not.toContainText("Weak TLS listener");
  expect(captured.delete).toBe("risk-2");
});
