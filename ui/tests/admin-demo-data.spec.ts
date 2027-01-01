import { expect, test } from "@playwright/test";

test("settings and admin seeds labelled sample data", async ({ page }) => {
  let calls = 0;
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
    if (path === "/api/admin/release-check") return route.fulfill({ status: 200, json: { release_ready: true, checks: [] } });
    if (path === "/api/admin/onboarding-status") {
      return route.fulfill({ status: 200, json: { tenant_id: "default", ready: true, completed: 6, total: 6, steps: [] } });
    }
    if (path === "/api/admin/security-health") {
      return route.fulfill({ status: 200, json: { status: "ok", checks: [], warnings: [], rotation_guide: [] } });
    }
    if (path === "/api/admin/oidc-config") return route.fulfill({ status: 404, json: { error: "not configured" } });
    if (path === "/api/tenant/feature-flags") {
      return route.fulfill({ status: 200, json: { tenant_id: "default", flags: {}, available: [] } });
    }
    if (path === "/api/admin/demo-data" && method === "POST") {
      calls += 1;
      return route.fulfill({ status: 201, json: { status: "seeded", host_uuid: "janus-demo-abc123", findings: 3, components: 2 } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());

  await expect(page.getByRole("heading", { name: "Demo and sample data" })).toBeVisible();
  await page.getByRole("button", { name: "Seed sample data" }).click();
  await expect.poll(() => calls).toBe(1);
  await expect(page.getByText("Seeded sample data: 3 findings, 2 components on janus-demo-abc123.")).toBeVisible();
});
