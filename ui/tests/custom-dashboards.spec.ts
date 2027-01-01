import { expect, test } from "@playwright/test";

test("Analytics manages custom saved dashboards", async ({ page }) => {
  const dashboards = [
    {
      dashboard_id: "dash-1",
      tenant_id: "default",
      name: "Executive board",
      description: "Quarterly review",
      widgets: [
        { type: "overview", title: "Posture overview", width: "full" },
        { type: "risk_register", title: "", width: "half" },
      ],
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
    if (path === "/api/risk-register") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/reports/schedules") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/dashboards" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(dashboards.length) }, json: dashboards });
    }
    if (path === "/api/dashboards" && method === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      captured.create = body;
      const saved = {
        dashboard_id: "dash-2",
        tenant_id: "default",
        name: String(body.name),
        description: String(body.description || ""),
        widgets: body.widgets as { type: string; title?: string; width?: string }[],
        created_by: "admin",
        updated_by: "admin",
        created_at: "2027-01-21T00:00:00Z",
        updated_at: "2027-01-21T00:00:00Z",
      };
      dashboards.push(saved);
      return route.fulfill({ status: 201, json: saved });
    }
    if (path.startsWith("/api/dashboards/") && method === "PUT") {
      const id = path.slice("/api/dashboards/".length);
      const body = request.postDataJSON() as Record<string, unknown>;
      captured.update = { id, ...body };
      const entry = dashboards.find(item => item.dashboard_id === id);
      if (!entry) return route.fulfill({ status: 404, json: { error: "dashboard not found" } });
      entry.name = String(body.name);
      entry.description = String(body.description || "");
      entry.widgets = body.widgets as { type: string; title?: string; width?: string }[];
      entry.updated_by = "admin";
      return route.fulfill({ status: 200, json: entry });
    }
    if (path.startsWith("/api/dashboards/") && method === "DELETE") {
      const id = path.slice("/api/dashboards/".length);
      captured.delete = id;
      const index = dashboards.findIndex(item => item.dashboard_id === id);
      if (index >= 0) dashboards.splice(index, 1);
      return route.fulfill({ status: 200, json: { deleted: true, dashboard_id: id } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-analytics") !== null);
  await page.evaluate(() => document.getElementById("tab-analytics")?.click());

  await expect(page.getByRole("heading", { name: "Custom Dashboards" })).toBeVisible();
  const existing = page.getByTestId("dashboard-dash-1");
  await expect(existing).toContainText("Executive board");
  await expect(existing).toContainText("Overview — Posture overview (full)");
  await expect(existing).toContainText("Risk register (half)");

  await page.getByLabel("Dashboard name").fill("Exec crypto view");
  await page.getByLabel("Dashboard description").fill("Board pack");
  await page.getByLabel("Widget type").selectOption("posture_trends");
  await page.getByLabel("Widget title").fill("30-day trend");
  await page.getByLabel("Widget width").selectOption("half");
  await page.getByRole("button", { name: "Add widget" }).click();
  await page.getByLabel("Widget type").selectOption("risk_register");
  await page.getByLabel("Widget width").selectOption("full");
  await page.getByRole("button", { name: "Add widget" }).click();

  const draft = page.getByRole("list", { name: "Dashboard widgets" });
  await expect(draft).toContainText("Posture trends — 30-day trend (half)");
  await expect(draft).toContainText("Risk register (full)");

  await page.getByRole("button", { name: "Save dashboard" }).click();
  await expect(page.getByText('Dashboard "Exec crypto view" created.')).toBeVisible();
  expect(captured.create).toMatchObject({
    name: "Exec crypto view",
    description: "Board pack",
    widgets: [
      { type: "posture_trends", title: "30-day trend", width: "half" },
      { type: "risk_register", title: "", width: "full" },
    ],
  });
  const created = page.getByTestId("dashboard-dash-2");
  await expect(created).toContainText("Exec crypto view");
  await expect(created).toContainText("Posture trends — 30-day trend (half)");

  await page.getByRole("button", { name: "Edit dashboard Exec crypto view" }).click();
  await expect(page.getByLabel("Dashboard name")).toHaveValue("Exec crypto view");
  await page.getByLabel("Dashboard name").fill("Exec view v2");
  await page.getByRole("button", { name: "Remove widget 2 from dashboard" }).click();
  await page.getByRole("button", { name: "Update dashboard" }).click();
  await expect(page.getByText('Dashboard "Exec view v2" updated.')).toBeVisible();
  expect(captured.update).toMatchObject({
    id: "dash-2",
    name: "Exec view v2",
    widgets: [{ type: "posture_trends", title: "30-day trend", width: "half" }],
  });
  await expect(page.getByTestId("dashboard-dash-2")).toContainText("Exec view v2");
  await expect(page.getByTestId("dashboard-dash-2")).not.toContainText("Risk register");

  await page.getByRole("button", { name: "Delete dashboard Exec view v2" }).click();
  await expect(page.getByText('Dashboard "Exec view v2" deleted.')).toBeVisible();
  await expect(page.getByTestId("dashboard-dash-2")).toHaveCount(0);
  expect(captured.delete).toBe("dash-2");
});

test("Viewer role can inspect custom dashboards without management controls", async ({ page }) => {
  const dashboards = [
    {
      dashboard_id: "dash-readonly",
      tenant_id: "default",
      name: "Read only view",
      description: "Shared board",
      widgets: [{ type: "overview", title: "Posture", width: "full" }],
      created_by: "alice",
      updated_by: "alice",
      created_at: "2027-01-10T00:00:00Z",
      updated_at: "2027-01-10T00:00:00Z",
    },
  ];
  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/analytics/trends") {
      return route.fulfill({ status: 200, json: { tenant_id: "default", days: 30, points: [], deltas: null } });
    }
    if (path === "/api/dashboards") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: dashboards });
    }
    if (path === "/api/reports/schedules" || path === "/api/analytics/mitigation-windows" || path === "/api/risk-register") {
      return route.fulfill({ status: 200, json: [] });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-analytics") !== null);
  await page.evaluate(() => localStorage.setItem("janus_role", "viewer"));
  await page.reload();
  await page.waitForFunction(() => document.getElementById("tab-analytics") !== null);
  await page.evaluate(() => document.getElementById("tab-analytics")?.click());

  await expect(page.getByRole("heading", { name: "Custom Dashboards" })).toBeVisible();
  await expect(page.getByTestId("dashboard-dash-readonly")).toContainText("Read only view");
  await expect(page.getByLabel("Dashboard name")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Edit dashboard Read only view" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Delete dashboard Read only view" })).toHaveCount(0);
  await expect(page.getByText("Operator or admin role is required to create, update or delete custom dashboards.")).toBeVisible();
});
