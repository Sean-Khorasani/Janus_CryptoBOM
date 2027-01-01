import { expect, test } from "@playwright/test";

test("Analytics manages mitigation windows", async ({ page }) => {
  const windows = [
    {
      window_id: "win-1",
      tenant_id: "default",
      label: "Q1 TLS migration",
      description: "Change freeze for gateway rollout",
      starts_at: "2027-02-01T10:00:00Z",
      ends_at: "2027-02-01T14:00:00Z",
      created_by: "alice",
      created_at: "2027-01-20T09:00:00Z",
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
    if (path === "/api/analytics/mitigation-windows" && method === "GET") {
      return route.fulfill({ status: 200, json: windows });
    }
    if (path === "/api/analytics/mitigation-windows" && method === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      captured.create = body;
      windows.push({
        window_id: "win-2",
        tenant_id: "default",
        label: String(body.label),
        description: String(body.description || ""),
        starts_at: String(body.starts_at),
        ends_at: String(body.ends_at),
        created_by: "admin",
        created_at: "2027-01-21T09:00:00Z",
      });
      return route.fulfill({ status: 201, json: windows[windows.length - 1] });
    }
    if (path.startsWith("/api/analytics/mitigation-windows/") && method === "DELETE") {
      const id = path.slice("/api/analytics/mitigation-windows/".length);
      captured.delete = id;
      const index = windows.findIndex(item => item.window_id === id);
      if (index >= 0) windows.splice(index, 1);
      return route.fulfill({ status: 200, json: { deleted: true, window_id: id } });
    }
    if (path === "/api/reports/schedules" && method === "GET") {
      return route.fulfill({ status: 200, json: [] });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-analytics") !== null);
  await page.evaluate(() => document.getElementById("tab-analytics")?.click());

  await expect(page.getByRole("heading", { name: "Mitigation Windows" })).toBeVisible();
  const table = page.getByRole("table", { name: "Mitigation windows" });
  await expect(table).toContainText("Q1 TLS migration");
  await expect(table).toContainText("Change freeze for gateway rollout");

  await page.getByLabel("Mitigation window label").fill("Q2 PQC rollout");
  await page.getByLabel("Mitigation window description").fill("Upgrade load balancers");
  await page.getByLabel("Mitigation window starts at").fill("2030-04-01T09:00");
  await page.getByLabel("Mitigation window ends at").fill("2030-04-01T11:00");
  await page.getByRole("button", { name: "Add mitigation window" }).click();

  await expect(page.getByText('Mitigation window "Q2 PQC rollout" added.')).toBeVisible();
  await expect(table).toContainText("Q2 PQC rollout");
  expect(captured.create).toMatchObject({
    label: "Q2 PQC rollout",
    description: "Upgrade load balancers",
  });
  expect(Date.parse(String((captured.create as Record<string, unknown>).starts_at))).toBeLessThan(
    Date.parse(String((captured.create as Record<string, unknown>).ends_at)),
  );

  await page.getByRole("button", { name: "Delete mitigation window Q2 PQC rollout" }).click();
  await expect(page.getByText('Mitigation window "Q2 PQC rollout" deleted.')).toBeVisible();
  await expect(table).not.toContainText("Q2 PQC rollout");
  expect(captured.delete).toBe("win-2");
});
