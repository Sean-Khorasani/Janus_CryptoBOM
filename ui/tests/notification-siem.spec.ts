import { expect, test } from "@playwright/test";

test("Notification Routes configure masked Sentinel and QRadar channels", async ({ page }) => {
  const sentinelSharedKey = Buffer.from("shared-key-bytes").toString("base64");
  const routes: Array<Record<string, unknown>> = [];
  const created: Array<Record<string, unknown>> = [];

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
      const body = request.postDataJSON() as Record<string, unknown>;
      created.push(body);
      const channel = String(body.channel);
      const saved = {
        route_id: `route-${channel}`, tenant_id: "default", name: String(body.name),
        channel, target: "***",
        config: channel === "sentinel"
          ? { workspace_id: "ws-1", shared_key: "***", log_type: "JanusFindings" }
          : { sec_token: "***" },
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

  // Sentinel route
  await page.getByLabel("Route channel").selectOption("sentinel");
  await page.getByLabel("Route name").fill("Sentinel Workspace");
  await page.getByLabel("Route target").fill("https://ws-1.ods.opinsights.azure.com/api/logs?api-version=2016-04-01");
  await page.getByLabel("Sentinel workspace ID").fill("ws-1");
  await page.getByLabel("Sentinel shared key").fill(sentinelSharedKey);
  await page.getByLabel("Sentinel log type").fill("JanusFindings");
  await page.getByRole("button", { name: "Create route" }).click();

  await expect(page.getByText("Notification route created.")).toBeVisible();
  expect(created[0]).toMatchObject({
    name: "Sentinel Workspace",
    channel: "sentinel",
    target: "https://ws-1.ods.opinsights.azure.com/api/logs?api-version=2016-04-01",
    config: { workspace_id: "ws-1", shared_key: sentinelSharedKey, log_type: "JanusFindings" },
  });
  const sentinelRow = page.getByRole("row").filter({ hasText: "Sentinel Workspace" });
  await expect(sentinelRow).toContainText("sentinel");
  await expect(sentinelRow).toContainText("***");
  await expect(page.locator("body")).not.toContainText(sentinelSharedKey);

  // QRadar route
  await page.getByLabel("Route channel").selectOption("qradar");
  await page.getByLabel("Route name").fill("QRadar Console");
  await page.getByLabel("Route target").fill("https://qradar.example");
  await page.getByLabel("QRadar SEC token").fill("qr-sec-token");
  await page.getByRole("button", { name: "Create route" }).click();

  await expect(page.getByText("Notification route created.")).toBeVisible();
  expect(created[1]).toMatchObject({
    name: "QRadar Console",
    channel: "qradar",
    target: "https://qradar.example",
    config: { sec_token: "qr-sec-token" },
  });
  const qradarRow = page.getByRole("row").filter({ hasText: "QRadar Console" });
  await expect(qradarRow).toContainText("qradar");
  await expect(qradarRow).toContainText("***");
  await expect(page.locator("body")).not.toContainText("qr-sec-token");
});
