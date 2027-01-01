import { expect, test } from "@playwright/test";

test("Analytics tab creates PDF email report schedules and preserves delivery settings on toggle", async ({ page }) => {
  const schedules: Array<Record<string, unknown>> = [];
  const captured: Record<string, unknown> = {};
  const emailRoutes = [
    { route_id: "route-email-12345678", name: "SOC mailbox", channel: "email", enabled: true },
    { route_id: "route-slack", name: "Chat alerts", channel: "slack", enabled: true },
  ];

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
      return route.fulfill({ status: 200, json: { tenant_id: "default", days: 30, points: [], deltas: null, mitigation_windows: [] } });
    }
    if (path === "/api/notifications/routes") return route.fulfill({ status: 200, json: emailRoutes });
    if (path === "/api/reports/schedules" && method === "GET") {
      return route.fulfill({ status: 200, json: schedules });
    }
    if (path === "/api/reports/schedules" && method === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      captured.create = body;
      if (String(body.email_to || "").includes("bad")) {
        return route.fulfill({ status: 400, json: { error: "email_to contains an invalid email address" } });
      }
      const saved = {
        schedule_id: "sched-email-1",
        name: String(body.name),
        format: String(body.format),
        interval_hours: Number(body.interval_hours),
        delivery_channel: String(body.delivery_channel || "webhook"),
        webhook_url: String(body.webhook_url || ""),
        route_id: String(body.route_id || ""),
        email_to: String(body.email_to || ""),
        has_secret: Boolean(body.secret_token),
        enabled: Boolean(body.enabled),
        next_run_at: "2027-01-03T06:00:00Z",
        last_status: "", last_error: "",
        created_at: "2027-01-01T01:00:00Z", updated_at: "2027-01-01T01:00:00Z",
      };
      schedules.push(saved);
      return route.fulfill({ status: 201, json: saved });
    }
    if (path.startsWith("/api/reports/schedules/")) {
      const rest = path.slice("/api/reports/schedules/".length);
      if (rest.endsWith("/run") && method === "POST") {
        const id = rest.slice(0, -"/run".length);
        captured.run = id;
        return route.fulfill({ status: 200, json: { schedule_id: id, status: "delivered" } });
      }
      const sched = schedules.find(item => item.schedule_id === rest);
      if (method === "PUT" && sched) {
        const body = request.postDataJSON() as Record<string, unknown>;
        captured.update = { id: rest, ...body };
        Object.assign(sched, body);
        return route.fulfill({ status: 200, json: sched });
      }
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-analytics") !== null);
  await page.evaluate(() => document.getElementById("tab-analytics")?.click());

  await expect(page.getByRole("heading", { name: "Scheduled reports" })).toBeVisible();
  await expect(page.getByLabel("Report schedule format").locator('option[value="pdf"]')).toHaveCount(1);
  // Default webhook channel shows webhook URL + secret and no email fields.
  await expect(page.getByLabel("Report schedule webhook URL")).toBeVisible();
  await expect(page.getByLabel("Report schedule email route")).toHaveCount(0);

  await page.getByLabel("Report schedule delivery channel").selectOption("email");
  await expect(page.getByLabel("Report schedule webhook URL")).toHaveCount(0);
  const emailRouteSelect = page.getByLabel("Report schedule email route");
  await expect(emailRouteSelect).toBeVisible();
  // Only email routes appear in options (slack excluded).
  await expect(emailRouteSelect.locator('option[value="route-slack"]')).toHaveCount(0);
  await expect(emailRouteSelect.locator('option[value="route-email-12345678"]')).toHaveCount(1);

  await page.getByLabel("Report schedule name").fill("Daily PDF digest");
  await page.getByLabel("Report schedule format").selectOption("pdf");
  await page.getByLabel("Report schedule interval hours").fill("12");
  await page.getByLabel("Report schedule email route").selectOption("route-email-12345678");
  await page.getByLabel("Report schedule email recipients").fill("bad");

  await page.getByRole("button", { name: "Create report schedule" }).click();
  await expect(page.getByText("email_to contains an invalid email address")).toBeVisible();

  await page.getByLabel("Report schedule email recipients").fill("soc@example.com, lead@example.com");
  await page.getByRole("button", { name: "Create report schedule" }).click();
  await expect(page.getByText("Created report schedule Daily PDF digest (pdf, every 12h)")).toBeVisible();
  expect(captured.create).toEqual({
    name: "Daily PDF digest",
    format: "pdf",
    interval_hours: 12,
    delivery_channel: "email",
    webhook_url: "",
    route_id: "route-email-12345678",
    email_to: "soc@example.com, lead@example.com",
    secret_token: "",
    enabled: true,
  });
  const table = page.getByRole("table", { name: "Report schedules" });
  await expect(table).toContainText("Daily PDF digest");
  await expect(table).toContainText("email: soc@example.com, lead@example.com");

  await page.getByRole("button", { name: "Disable report schedule Daily PDF digest" }).click();
  await expect(page.getByText("Daily PDF digest disabled")).toBeVisible();
  expect(captured.update).toMatchObject({
    id: "sched-email-1",
    delivery_channel: "email",
    route_id: "route-email-12345678",
    email_to: "soc@example.com, lead@example.com",
    enabled: false,
  });

  await page.getByRole("button", { name: "Run report schedule Daily PDF digest now" }).click();
  await expect(page.getByText("Delivered report Daily PDF digest")).toBeVisible();
  expect(captured.run).toBe("sched-email-1");

  // Switch form back to webhook -> PDF webhook schedule works too.
  await page.getByLabel("Report schedule delivery channel").selectOption("webhook");
  await expect(page.getByLabel("Report schedule webhook URL")).toBeVisible();
  await expect(page.getByLabel("Report schedule email route")).toHaveCount(0);
  await page.getByLabel("Report schedule name").fill("Weekly PDF webhook");
  await page.getByLabel("Report schedule format").selectOption("pdf");
  await page.getByLabel("Report schedule webhook URL").fill("https://siem.example.com/pdf");
  await page.getByRole("button", { name: "Create report schedule" }).click();
  await expect(page.getByText("Created report schedule Weekly PDF webhook (pdf, every 24h)")).toBeVisible();
  expect(captured.create).toMatchObject({ name: "Weekly PDF webhook", format: "pdf", delivery_channel: "webhook", webhook_url: "https://siem.example.com/pdf" });
});
