import { expect, test } from "@playwright/test";

test("Analytics tab manages scheduled webhook reports", async ({ page }) => {
  const schedules = [
    {
      schedule_id: "sched-1", name: "Weekly export", format: "json", interval_hours: 24,
      webhook_url: "https://siem.example.com/reports", has_secret: true, enabled: true,
      next_run_at: "2027-01-03T00:00:00Z", last_status: "", last_error: "",
      created_at: "2027-01-01T00:00:00Z", updated_at: "2027-01-01T00:00:00Z",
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
    if (path === "/api/reports/schedules" && method === "GET") {
      return route.fulfill({ status: 200, json: schedules });
    }
    if (path === "/api/reports/schedules" && method === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      captured.create = body;
      schedules.push({
        schedule_id: "sched-new",
        name: String(body.name),
        format: String(body.format),
        interval_hours: Number(body.interval_hours),
        webhook_url: String(body.webhook_url),
        has_secret: Boolean(body.secret_token),
        enabled: Boolean(body.enabled),
        next_run_at: "2027-01-03T06:00:00Z",
        last_status: "", last_error: "",
        created_at: "2027-01-01T01:00:00Z", updated_at: "2027-01-01T01:00:00Z",
      });
      return route.fulfill({ status: 201, json: schedules[schedules.length - 1] });
    }
    if (path.startsWith("/api/reports/schedules/")) {
      const rest = path.slice("/api/reports/schedules/".length);
      if (rest.endsWith("/run") && method === "POST") {
        const id = rest.slice(0, -"/run".length);
        captured.run = id;
        const sched = schedules.find(item => item.schedule_id === id);
        if (sched) sched.last_status = "delivered";
        return route.fulfill({ status: 200, json: { schedule_id: id, status: "delivered" } });
      }
      const sched = schedules.find(item => item.schedule_id === rest);
      if (method === "PUT" && sched) {
        const body = request.postDataJSON() as Record<string, unknown>;
        captured.update = { id: rest, ...body };
        sched.enabled = Boolean(body.enabled);
        sched.name = String(body.name);
        return route.fulfill({ status: 200, json: sched });
      }
      if (method === "DELETE" && sched) {
        captured.delete = rest;
        schedules.splice(schedules.indexOf(sched), 1);
        return route.fulfill({ status: 200, json: { status: "deleted", schedule_id: rest } });
      }
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-analytics") !== null);
  await page.evaluate(() => document.getElementById("tab-analytics")?.click());

  await expect(page.getByRole("heading", { name: "Scheduled reports" })).toBeVisible();
  await expect(page.getByLabel("Report schedule format").locator('option[value="ocsf"]')).toHaveCount(1);
  await expect(page.getByLabel("Report schedule format").locator('option[value="cef"]')).toHaveCount(1);
  await expect(page.getByRole("table", { name: "Report schedules" })).toContainText("Weekly export");
  await expect(page.getByRole("table", { name: "Report schedules" })).toContainText("signed");

  await page.getByRole("button", { name: "Run report schedule Weekly export now" }).click();
  await expect(page.getByText("Delivered report Weekly export")).toBeVisible();
  expect(captured.run).toBe("sched-1");
  await expect(page.getByRole("table", { name: "Report schedules" })).toContainText("delivered");

  await page.getByRole("button", { name: "Disable report schedule Weekly export" }).click();
  await expect(page.getByText("Weekly export disabled")).toBeVisible();
  expect(captured.update).toMatchObject({ id: "sched-1", enabled: false, secret_token: "" });
  await expect(page.getByRole("button", { name: "Enable report schedule Weekly export" })).toBeVisible();

  await page.getByLabel("Report schedule name").fill("Daily CSV");
  await page.getByLabel("Report schedule format").selectOption("csv");
  await page.getByLabel("Report schedule interval hours").fill("6");
  await page.getByLabel("Report schedule webhook URL").fill("https://siem.example.com/hook");
  await page.getByLabel("Report schedule secret").fill("topsecret-value");
  await page.getByRole("button", { name: "Create report schedule" }).click();
  await expect(page.getByText("Created report schedule Daily CSV (csv, every 6h)")).toBeVisible();
  expect(captured.create).toMatchObject({
    name: "Daily CSV",
    format: "csv",
    interval_hours: 6,
    webhook_url: "https://siem.example.com/hook",
    secret_token: "topsecret-value",
    enabled: true,
  });
  await expect(page.getByRole("table", { name: "Report schedules" })).toContainText("Daily CSV");
  await expect(page.locator("body")).not.toContainText("topsecret-value");

  await page.getByRole("button", { name: "Delete report schedule Daily CSV" }).click();
  await expect(page.getByText("Deleted report schedule Daily CSV")).toBeVisible();
  expect(captured.delete).toBe("sched-new");
  await expect(page.getByRole("table", { name: "Report schedules" })).not.toContainText("Daily CSV");
});
