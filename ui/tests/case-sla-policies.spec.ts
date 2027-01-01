import { expect, test } from "@playwright/test";

test("Cases tab configures per-priority SLA policies and resets defaults", async ({ page }) => {
  let policies = [
    { priority: "low", resolution_hours: 0, escalation_cooldown_minutes: 240, configured: false },
    { priority: "medium", resolution_hours: 0, escalation_cooldown_minutes: 240, configured: false },
    { priority: "high", resolution_hours: 0, escalation_cooldown_minutes: 240, configured: false },
    { priority: "critical", resolution_hours: 0, escalation_cooldown_minutes: 240, configured: false },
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
    if (path === "/api/cases" && method === "GET") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/cases/sla-policies" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(policies.length) }, json: policies });
    }
    if (path.startsWith("/api/cases/sla-policies/")) {
      const priority = decodeURIComponent(path.slice("/api/cases/sla-policies/".length));
      const idx = policies.findIndex(policy => policy.priority === priority);
      if (method === "PUT") {
        const body = request.postDataJSON() as { resolution_hours: number; escalation_cooldown_minutes: number };
        captured.put = { priority, body };
        if (body.resolution_hours < 1 || body.resolution_hours > 720) {
          return route.fulfill({ status: 400, json: { error: "resolution_hours must be between 1 and 720" } });
        }
        const updated = {
          priority,
          resolution_hours: body.resolution_hours,
          escalation_cooldown_minutes: body.escalation_cooldown_minutes || 240,
          configured: true,
          updated_by: "admin",
          updated_at: "2027-01-01T08:00:00Z"
        };
        policies[idx] = updated;
        return route.fulfill({ status: 200, json: updated });
      }
      if (method === "DELETE") {
        captured.delete = priority;
        const reset = { priority, resolution_hours: 0, escalation_cooldown_minutes: 240, configured: false };
        policies[idx] = reset;
        return route.fulfill({ status: 200, json: { deleted: true, priority } });
      }
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());
  await expect(page.getByRole("heading", { name: "SOC Cases" })).toBeVisible();
  const table = page.getByRole("table", { name: "Case SLA policies" });
  await expect(table).toBeVisible();
  await expect(page.getByLabel("SLA resolution hours high")).toHaveValue("");
  await expect(page.getByLabel("SLA escalation cooldown minutes high")).toHaveValue("240");

  await page.getByLabel("SLA resolution hours high").fill("24");
  await page.getByLabel("SLA escalation cooldown minutes high").fill("60");
  await page.getByRole("button", { name: "Save SLA policy high" }).click();
  await expect(page.getByText("SLA policy saved for high.")).toBeVisible();
  expect(captured.put).toEqual({ priority: "high", body: { resolution_hours: 24, escalation_cooldown_minutes: 60 } });
  await expect(table).toContainText("configured");
  await expect(page.getByLabel("SLA resolution hours high")).toHaveValue("24");
  await expect(page.getByLabel("SLA escalation cooldown minutes high")).toHaveValue("60");

  await page.getByLabel("SLA resolution hours low").fill("");
  await page.getByRole("button", { name: "Save SLA policy low" }).click();
  await expect(page.getByText("resolution_hours must be between 1 and 720")).toBeVisible();

  await page.getByRole("button", { name: "Reset SLA policy high" }).click();
  await expect(page.getByText("SLA policy reset for high.")).toBeVisible();
  expect(captured.delete).toBe("high");
  await expect(page.getByLabel("SLA resolution hours high")).toHaveValue("");
  await expect(page.getByLabel("SLA escalation cooldown minutes high")).toHaveValue("240");
});

test("Viewer role sees SLA policy defaults without controls", async ({ page }) => {
  await page.route("**/api/**", route => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/cases") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/cases/sla-policies") {
      return route.fulfill({
        status: 200,
        json: [
          { priority: "low", resolution_hours: 0, escalation_cooldown_minutes: 240, configured: false },
          { priority: "high", resolution_hours: 24, escalation_cooldown_minutes: 60, configured: true },
        ],
      });
    }
    return route.fulfill({ status: 200, json: [] });
  });
  await page.goto("/");
  await page.evaluate(() => localStorage.setItem("janus_role", "viewer"));
  await page.reload();
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());
  await expect(page.getByRole("heading", { name: "SOC Cases" })).toBeVisible();
  const table = page.getByRole("table", { name: "Case SLA policies" });
  await expect(table).toContainText("24h");
  await expect(table).toContainText("60");
  await expect(page.getByLabel("SLA resolution hours high")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Save SLA policy high" })).toHaveCount(0);
});
