import { expect, test } from "@playwright/test";

test("Notification Routes configure a masked Elastic channel", async ({ page }) => {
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
    if (path === "/api/notifications/routes" && method === "GET") return route.fulfill({ status: 200, json: routes });
    if (path === "/api/notifications/routes" && method === "POST") {
      createdBody = request.postDataJSON() as Record<string, unknown>;
      const saved = {
        route_id: "route-elastic", tenant_id: "default", name: String(createdBody.name),
        channel: "elastic", target: "***", config: { api_key: "***", dataset: "security.findings" },
        min_severity: 5, dedup_minutes: 60, enabled: true,
        created_at: "2027-01-22T00:00:00Z", updated_at: "2027-01-22T00:00:00Z",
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
  await page.getByLabel("Route channel").selectOption("elastic");
  await page.getByLabel("Route name").fill("Elastic Security");
  await page.getByLabel("Route target").fill("https://elastic.example/_doc");
  await page.getByLabel("Elastic API key").fill("elastic-api-key");
  await page.getByLabel("Elastic dataset").fill("security.findings");
  await page.getByRole("button", { name: "Create route" }).click();

  await expect(page.getByText("Notification route created.")).toBeVisible();
  expect(createdBody).toMatchObject({
    name: "Elastic Security",
    channel: "elastic",
    target: "https://elastic.example/_doc",
    config: { api_key: "elastic-api-key", dataset: "security.findings" },
  });
  const row = page.getByRole("row").filter({ hasText: "Elastic Security" });
  await expect(row).toContainText("elastic");
  await expect(row).toContainText("***");
  await expect(page.locator("body")).not.toContainText("elastic-api-key");
});
