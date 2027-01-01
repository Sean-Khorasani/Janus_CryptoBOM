import { expect, test } from "@playwright/test";

test("Notification Routes configure a masked Splunk HEC channel", async ({ page }) => {
  const routes: Array<Record<string, unknown>> = [];
  let createdBody: Record<string, unknown> | null = null;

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
    if (path === "/api/notifications/routes" && method === "GET") {
      return route.fulfill({ status: 200, json: routes });
    }
    if (path === "/api/notifications/routes" && method === "POST") {
      createdBody = request.postDataJSON() as Record<string, unknown>;
      const saved = {
        route_id: "route-splunk",
        tenant_id: "default",
        name: String(createdBody.name),
        channel: String(createdBody.channel),
        target: "***",
        config: { token: "***", index: "security", sourcetype: "janus:crypto:finding" },
        min_severity: Number(createdBody.min_severity),
        dedup_minutes: Number(createdBody.dedup_minutes),
        enabled: Boolean(createdBody.enabled),
        created_at: "2027-01-22T00:00:00Z",
        updated_at: "2027-01-22T00:00:00Z",
      };
      routes.push(saved);
      return route.fulfill({ status: 201, json: saved });
    }
    if (path === "/api/notifications/deliveries") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/retention") return route.fulfill({ status: 200, json: { retention_days: 90, auto_purge: true } });
    if (path === "/api/fleet/config") return route.fulfill({ status: 200, json: { exclude_dirs: "", min_key_size: 2048, scan_schedule: "daily" } });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.evaluate(() => document.getElementById("tab-fleet")?.click());

  await expect(page.getByRole("heading", { name: "Notification Routes" })).toBeVisible();
  await page.getByLabel("Route channel").selectOption("splunk_hec");
  await expect(page.getByLabel("Splunk HEC token")).toBeVisible();
  await page.getByLabel("Route name").fill("Splunk security");
  await page.getByLabel("Route target").fill("https://splunk.example:8088/services/collector/event");
  await page.getByLabel("Splunk HEC token").fill("hec-secret-token");
  await page.getByLabel("Splunk HEC index").fill("security");
  await page.getByLabel("Splunk HEC sourcetype").fill("janus:crypto:finding");
  await page.getByRole("button", { name: "Create route" }).click();

  await expect(page.getByText("Notification route created.")).toBeVisible();
  expect(createdBody).toMatchObject({
    name: "Splunk security",
    channel: "splunk_hec",
    target: "https://splunk.example:8088/services/collector/event",
    config: { token: "hec-secret-token", index: "security", sourcetype: "janus:crypto:finding" },
    min_severity: 5,
    dedup_minutes: 60,
    enabled: true,
  });
  const routeRow = page.getByRole("row").filter({ hasText: "Splunk security" });
  await expect(routeRow).toContainText("splunk_hec");
  await expect(routeRow).toContainText("***");
  await expect(page.locator("body")).not.toContainText("hec-secret-token");
});
