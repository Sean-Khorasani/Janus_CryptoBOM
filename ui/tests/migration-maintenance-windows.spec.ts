import { expect, test } from "@playwright/test";

test("Analytics panel creates blackout and maintenance windows with kind labels", async ({ page }) => {
  const windows: Array<Record<string, unknown>> = [
    {
      window_id: "win-ann", tenant_id: "default", label: "Baseline note", kind: "annotation",
      starts_at: "2027-02-01T10:00:00Z", ends_at: "2027-02-01T12:00:00Z", created_at: "2027-01-20T09:00:00Z",
    },
  ];
  const bodies: Array<Record<string, unknown>> = [];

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
    if (path === "/api/analytics/trends") return route.fulfill({ status: 200, json: { tenant_id: "default", days: 30, points: [], deltas: null, mitigation_windows: [] } });
    if (path === "/api/reports/schedules") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/analytics/mitigation-windows" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(windows.length) }, json: windows });
    }
    if (path === "/api/analytics/mitigation-windows" && method === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      bodies.push(body);
      const saved = {
        ...body, window_id: "win-" + (windows.length + 1), tenant_id: "default",
        created_at: "2027-01-21T09:00:00Z",
      };
      windows.push(saved);
      return route.fulfill({ status: 201, json: saved });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-analytics") !== null);
  await page.evaluate(() => document.getElementById("tab-analytics")?.click());
  await expect(page.getByRole("heading", { name: "Mitigation Windows" })).toBeVisible();
  await expect(page.getByTestId("kind-win-ann")).toHaveText("annotation");

  await page.getByLabel("Mitigation window label").fill("Weekend freeze");
  await page.getByLabel("Mitigation window kind").selectOption("blackout");
  await page.getByLabel("Mitigation window starts at").fill("2030-05-03T00:00");
  await page.getByLabel("Mitigation window ends at").fill("2030-05-04T00:00");
  await page.getByRole("button", { name: "Add mitigation window" }).click();
  await expect(page.getByText('Mitigation window "Weekend freeze" added.')).toBeVisible();
  expect(bodies[0]).toMatchObject({ label: "Weekend freeze", kind: "blackout" });
  await expect(page.getByTestId("kind-win-2")).toHaveText("blackout");
  // Kind select resets to annotation after successful add.
  await expect(page.getByLabel("Mitigation window kind")).toHaveValue("annotation");

  await page.getByLabel("Mitigation window label").fill("Approved change window");
  await page.getByLabel("Mitigation window kind").selectOption("maintenance");
  await page.getByLabel("Mitigation window starts at").fill("2030-05-05T02:00");
  await page.getByLabel("Mitigation window ends at").fill("2030-05-05T06:00");
  await page.getByRole("button", { name: "Add mitigation window" }).click();
  await expect(page.getByText('Mitigation window "Approved change window" added.')).toBeVisible();
  expect(bodies[1]).toMatchObject({ label: "Approved change window", kind: "maintenance" });
});

test("Tenant settings toggles maintenance window enforcement", async ({ page }) => {
  let saved: Record<string, unknown> | null = null;
  let settings: Record<string, unknown> = {
    tenant_id: "default", display_name: "SOC", primary_color: "#11845b",
    support_email: "", support_url: "", max_api_tokens: 0, max_local_users: 0,
    legal_hold: false, legal_hold_reason: "", data_region: "us-east-1",
    consent_llm_processing: true, consent_binary_analysis: true, consent_memory_scraping: true,
    enforce_maintenance_windows: false, updated_by: "admin",
  };

  await page.route("**/api/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/tenant/settings" && request.method() === "GET") return route.fulfill({ status: 200, json: settings });
    if (path === "/api/tenant/settings" && request.method() === "PUT") {
      saved = request.postDataJSON() as Record<string, unknown>;
      settings = { ...settings, ...(saved as Record<string, unknown>) };
      return route.fulfill({ status: 200, json: settings });
    }
    if (path === "/api/tenant/update-policy") return route.fulfill({ status: 200, json: { tenant_id: "default", channel: "stable", rollout_percent: 100, paused: false } });
    if (path === "/api/fleet/config") return route.fulfill({ status: 200, json: { exclude_dirs: "", min_key_size: 2048, scan_schedule: "daily" } });
    if (path === "/api/retention") return route.fulfill({ status: 200, json: { retention_days: 90, auto_purge: true } });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.evaluate(() => document.getElementById("tab-fleet")?.click());
  await expect(page.getByRole("heading", { name: "Tenant Settings" })).toBeVisible();
  const checkbox = page.getByLabel("Enforce maintenance windows");
  await expect(checkbox).not.toBeChecked();
  await checkbox.check();
  await page.getByRole("button", { name: "Save tenant settings" }).click();
  await expect(page.getByText("Tenant settings saved")).toBeVisible();
  expect(saved).toMatchObject({ enforce_maintenance_windows: true });
  await expect(checkbox).toBeChecked();
});
