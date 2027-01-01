import { expect, test } from "@playwright/test";

test("settings and admin edits tenant feature flags with server enforcement notice", async ({ page }) => {
  const definitions = [
    { key: "llm_analysis", title: "LLM analysis", description: "AI-assisted finding analysis, remediation suggestions and the LLM proxy." },
    { key: "scheduled_reports", title: "Scheduled reports", description: "Create, update and run scheduled webhook report deliveries." },
    { key: "async_exports", title: "Async exports", description: "Queue new asynchronous export jobs through /api/exports." },
    { key: "scim_provisioning", title: "SCIM provisioning", description: "SCIM 2.0 user and group provisioning API under /scim/v2." }
  ];
  let savedFlags: Record<string, boolean> = {
    llm_analysis: true,
    scheduled_reports: true,
    async_exports: true,
    scim_provisioning: true
  };
  let putBody: { flags?: Record<string, boolean> } | null = null;

  await page.route("**/api/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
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
      if (method === "GET") {
        return route.fulfill({
          status: 200,
          json: { tenant_id: "default", flags: savedFlags, available: definitions, updated_by: "admin", updated_at: "2027-01-01T00:00:00Z" }
        });
      }
      if (method === "PUT") {
        putBody = request.postDataJSON() as { flags?: Record<string, boolean> };
        savedFlags = { ...savedFlags, ...(putBody.flags || {}) };
        return route.fulfill({
          status: 200,
          json: { tenant_id: "default", flags: savedFlags, available: definitions, updated_by: "admin", updated_at: "2027-01-01T01:00:00Z" }
        });
      }
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());

  await expect(page.getByRole("heading", { name: "Tenant feature flags" })).toBeVisible();
  await expect(page.getByText("Last updated by admin")).toBeVisible();
  for (const definition of definitions) {
    await expect(page.getByLabel(definition.title, { exact: true })).toBeChecked();
  }
  await expect(page.getByText("enforced by the server")).toBeVisible();

  await page.getByLabel("LLM analysis", { exact: true }).uncheck();
  await page.getByLabel("Async exports", { exact: true }).uncheck();
  await expect(page.getByLabel("Scheduled reports", { exact: true })).toBeChecked();

  await page.getByRole("button", { name: "Save feature flags" }).click();
  await expect(page.getByText("Feature flags saved")).toBeVisible();
  expect(putBody?.flags).toMatchObject({
    llm_analysis: false,
    scheduled_reports: true,
    async_exports: false,
    scim_provisioning: true
  });
  await expect(page.getByLabel("LLM analysis", { exact: true })).not.toBeChecked();
  await expect(page.getByLabel("Async exports", { exact: true })).not.toBeChecked();
});
