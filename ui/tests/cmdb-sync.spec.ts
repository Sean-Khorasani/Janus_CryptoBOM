import { expect, test } from "@playwright/test";

test("settings and admin configures CMDB sync and applies inventory updates", async ({ page }) => {
  const cmdbPassword = ["cmdb", "pass", "value"].join("-");
  let config: Record<string, unknown> = { configured: false };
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
    if (path === "/api/admin/release-check") return route.fulfill({ status: 200, json: { release_ready: true, checks: [] } });
    if (path === "/api/admin/cmdb") {
      if (method === "GET") return route.fulfill({ status: 200, json: config });
      if (method === "PUT") {
        captured.config = request.postDataJSON();
        const body = captured.config as Record<string, unknown>;
        config = {
          configured: true,
          tenant_id: "default",
          provider: body.provider,
          base_url: body.base_url,
          resource: body.resource || "cmdb_ci",
          query: body.query,
          username: body.username,
          password_configured: Boolean((config as { password_configured?: boolean }).password_configured) || Boolean(body.password) || Boolean(body.clear_password),
          field_mapping: body.field_mapping,
          last_sync_status: (config as { last_sync_status?: string }).last_sync_status || "",
          last_synced_at: (config as { last_synced_at?: string }).last_synced_at || "",
          last_matched: (config as { last_matched?: number }).last_matched ?? 0,
          last_updated: (config as { last_updated?: number }).last_updated ?? 0,
          last_unmatched: (config as { last_unmatched?: number }).last_unmatched ?? 0,
          last_skipped: (config as { last_skipped?: number }).last_skipped ?? 0,
          last_sync_error: ""
        };
        return route.fulfill({ status: 200, json: config });
      }
      if (method === "DELETE") {
        captured.configDelete = true;
        config = { configured: false };
        return route.fulfill({ status: 200, json: { deleted: true } });
      }
    }
    if (path === "/api/admin/cmdb/sync" && method === "POST") {
      captured.sync = true;
      config = {
        ...config,
        last_sync_status: "synced",
        last_synced_at: "2027-01-01T02:00:00Z",
        last_matched: 3,
        last_updated: 1,
        last_unmatched: 1,
        last_skipped: 0,
        last_sync_error: ""
      };
      return route.fulfill({ status: 200, json: { status: "synced", provider: "servicenow", matched: 3, updated: 1, unmatched: 1, skipped: 0, synced_at: "2027-01-01T02:00:00Z" } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());
  await expect(page.getByRole("heading", { name: "CMDB inventory sync" })).toBeVisible();
  await expect(page.getByText("No CMDB sync configuration yet.")).toBeVisible();

  await page.getByLabel("CMDB base URL").fill("https://instance.service-now.com");
  await page.getByLabel("CMDB resource").fill("cmdb_ci");
  await page.getByLabel("CMDB query").fill("install_status=1");
  await page.getByLabel("CMDB username").fill("svc-janus");
  await page.getByLabel("CMDB password", { exact: true }).fill(cmdbPassword);
  await page.getByLabel("CMDB field mapping JSON").fill('{"owner":"assigned_to","business_service":"business_service"}');
  await page.getByRole("button", { name: "Save CMDB config" }).click();
  await expect(page.getByText("CMDB sync configuration saved.")).toBeVisible();
  expect(captured.config).toEqual({
    provider: "servicenow",
    base_url: "https://instance.service-now.com",
    resource: "cmdb_ci",
    query: "install_status=1",
    username: "svc-janus",
    password: cmdbPassword,
    clear_password: false,
    field_mapping: { owner: "assigned_to", business_service: "business_service" }
  });
  await expect(page.getByText("Password: configured (masked)")).toBeVisible();
  await expect(page.getByLabel("CMDB password", { exact: true })).toHaveValue("");

  await page.getByRole("button", { name: "Sync CMDB now" }).click();
  await expect(page.getByText("CMDB sync complete: 3 matched, 1 updated, 1 unmatched, 0 skipped.")).toBeVisible();
  expect(captured.sync).toBe(true);
  await expect(page.getByText(/Last sync: synced/)).toBeVisible();
  await expect(page.getByText("Counts: 3 matched / 1 updated / 1 unmatched / 0 skipped")).toBeVisible();

  await page.getByRole("button", { name: "Delete CMDB config" }).click();
  await expect(page.getByText("CMDB sync configuration deleted.")).toBeVisible();
  expect(captured.configDelete).toBe(true);
  await expect(page.getByText("No CMDB sync configuration yet.")).toBeVisible();
});
