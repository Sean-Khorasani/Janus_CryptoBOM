import { expect, test } from "@playwright/test";

test("Notification Routes configure masked Jira and ServiceNow channels", async ({ page }) => {
  const routes: Array<Record<string, unknown>> = [];
  const createdBodies: Array<Record<string, unknown>> = [];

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
      const body = request.postDataJSON() as Record<string, unknown>;
      createdBodies.push(body);
      const channel = String(body.channel);
      const saved = {
        route_id: `route-${createdBodies.length}`,
        tenant_id: "default",
        name: String(body.name),
        channel,
        target: "***",
        config: channel === "jira"
          ? { email: "soc@example.com", api_token: "***", project_key: "SEC", issue_type: "Bug" }
          : { username: "svc-janus", password: "***", urgency: "1", category: "security" },
        min_severity: Number(body.min_severity),
        dedup_minutes: Number(body.dedup_minutes),
        enabled: Boolean(body.enabled),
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
  await page.getByLabel("Route channel").selectOption("jira");
  await page.getByLabel("Route name").fill("SOC Jira");
  await page.getByLabel("Route target").fill("https://acme.atlassian.net");
  await page.getByLabel("Jira email").fill("soc@example.com");
  await page.getByLabel("Jira API token").fill("jira-secret-token");
  await page.getByLabel("Jira project key").fill("sec");
  await page.getByLabel("Jira issue type").fill("Bug");
  await page.getByRole("button", { name: "Create route" }).click();
  await expect(page.getByText("Notification route created.")).toBeVisible();
  expect(createdBodies[0]).toMatchObject({
    name: "SOC Jira",
    channel: "jira",
    target: "https://acme.atlassian.net",
    config: { email: "soc@example.com", api_token: "jira-secret-token", project_key: "sec", issue_type: "Bug" },
  });

  await page.getByLabel("Route channel").selectOption("servicenow");
  await page.getByLabel("Route name").fill("SOC ServiceNow");
  await page.getByLabel("Route target").fill("https://acme.service-now.com");
  await page.getByLabel("ServiceNow username").fill("svc-janus");
  await page.getByLabel("ServiceNow password").fill("sn-secret-pass");
  await page.getByLabel("ServiceNow urgency").selectOption("1");
  await page.getByLabel("ServiceNow category").fill("security");
  await page.getByRole("button", { name: "Create route" }).click();
  await expect(page.getByText("Notification route created.")).toBeVisible();
  expect(createdBodies[1]).toMatchObject({
    name: "SOC ServiceNow",
    channel: "servicenow",
    target: "https://acme.service-now.com",
    config: { username: "svc-janus", password: "sn-secret-pass", urgency: "1", category: "security" },
  });

  const jiraRow = page.getByRole("row").filter({ hasText: "SOC Jira" });
  await expect(jiraRow).toContainText("jira");
  await expect(page.getByRole("row").filter({ hasText: "SOC ServiceNow" })).toContainText("servicenow");
  await expect(page.locator("body")).not.toContainText("jira-secret-token");
  await expect(page.locator("body")).not.toContainText("sn-secret-pass");
});
