import { expect, test } from "@playwright/test";

test("webhook console configures signing secret, queues test sends and shows/retries deliveries", async ({ page }) => {
  let hooks = [{ webhook_id: "wh1", url: "https://hooks.example.test/janus", active: true, secret_token: "[REDACTED]" }];
  let deliveries = [
    { delivery_id: "dlq1", webhook_id: "wh1", event_type: "janus.finding.critical", status: "dlq", attempts: 5, last_error: "webhook returned status 500" },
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
    if (path === "/api/webhooks" && method === "GET") return route.fulfill({ status: 200, json: hooks });
    if (path === "/api/webhooks" && method === "POST") {
      captured.webhook = request.postDataJSON();
      const body = captured.webhook as { url: string; secret_token?: string };
      hooks = [...hooks, { webhook_id: "wh2", url: body.url, active: true, secret_token: "[REDACTED]" }];
      return route.fulfill({ status: 200, json: { status: "saved" } });
    }
    if (path === "/api/webhooks/deliveries" && method === "GET") return route.fulfill({ status: 200, headers: { "X-Total-Count": String(deliveries.length) }, json: deliveries });
    if (path === "/api/webhooks/test" && method === "POST") {
      captured.test = request.postDataJSON();
      deliveries = [{ delivery_id: "test1", webhook_id: "wh1", event_type: "janus.webhook.test", status: "pending", attempts: 0 }, ...deliveries];
      return route.fulfill({ status: 202, json: { delivery_id: "test1", webhook_id: "wh1", event_type: "janus.webhook.test", status: "pending" } });
    }
    if (path === "/api/webhooks/deliveries/dlq1/retry" && method === "POST") {
      captured.retry = "dlq1";
      deliveries = deliveries.map(d => (d.delivery_id === "dlq1" ? { ...d, status: "pending", attempts: 0, last_error: "" } : d));
      return route.fulfill({ status: 200, json: deliveries[0] });
    }
    if (path === "/api/fleet/config") return route.fulfill({ status: 200, json: { exclude_dirs: "", min_key_size: 2048, scan_schedule: "daily" } });
    if (path === "/api/retention") return route.fulfill({ status: 200, json: { retention_days: 90, auto_purge: true } });
    if (path === "/api/tenant/update-policy") return route.fulfill({ status: 200, json: { tenant_id: "default", channel: "stable", rollout_percent: 100, paused: false } });
    if (path === "/api/tenant/settings") {
      return route.fulfill({ status: 200, json: { tenant_id: "default", display_name: "", primary_color: "#11845b", support_email: "", support_url: "", max_api_tokens: 0, max_local_users: 0, legal_hold: false } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.evaluate(() => document.getElementById("tab-fleet")?.click());
  await expect(page.getByRole("heading", { name: "Critical Webhook Alerts" })).toBeVisible();

  await page.getByLabel("New webhook URL").fill("https://hooks.example.test/new");
  await page.getByLabel("New webhook signing secret").fill("signing-secret");
  await page.getByRole("button", { name: "Add webhook" }).click();
  await expect.poll(() => captured.webhook).toMatchObject({ url: "https://hooks.example.test/new", secret_token: "signing-secret" });
  await expect(page.getByLabel("New webhook signing secret")).toHaveValue("");
  await expect(page.getByText("https://hooks.example.test/new")).toBeVisible();

  await page.getByRole("button", { name: "Send test webhook https://hooks.example.test/janus" }).click();
  await expect(page.getByText(/Test event queued \(delivery test1\)/)).toBeVisible();
  expect(captured.test).toEqual({ webhook_id: "wh1" });
  await expect(page.getByRole("list", { name: "Recent webhook deliveries" })).toContainText("janus.webhook.test");
  await expect(page.getByRole("list", { name: "Recent webhook deliveries" })).toContainText("janus.finding.critical");
  await expect(page.getByRole("list", { name: "Recent webhook deliveries" })).toContainText("dlq (attempts 5)");

  await page.getByRole("button", { name: "Retry webhook delivery dlq1" }).click();
  await expect(page.getByText("Delivery dlq1 requeued for retry.")).toBeVisible();
  expect(captured.retry).toBe("dlq1");
  await expect(page.getByRole("button", { name: "Retry webhook delivery dlq1" })).toHaveCount(0);
});
