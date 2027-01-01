import { expect, test } from "@playwright/test";

test("Cases tab creates, links, syncs and unlinks ITSM tickets", async ({ page }) => {
  const caseRow = {
    case_id: "case-a",
    tenant_id: "default",
    title: "Case A",
    summary: "Ticket sync case",
    status: "in_progress",
    priority: "high",
    queue: "incident",
    assignee: "alice",
    overdue: false,
    finding_ids: [],
    created_by: "alice",
    updated_by: "alice",
    created_at: "2027-01-10T00:00:00Z",
    updated_at: "2027-01-10T00:00:00Z",
  };
  let links: Array<Record<string, unknown>> = [
    {
      link_id: "link-1",
      case_id: "case-a",
      provider: "jira",
      route_id: "route-jira",
      external_key: "SEC-42",
      external_url: "https://jira.example/browse/SEC-42",
      external_status: "Done",
      external_status_category: "done",
      created_by: "alice",
      created_at: "2027-01-10T00:00:00Z",
      updated_at: "2027-01-10T00:00:00Z",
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
    if (path === "/api/cases" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [caseRow] });
    }
    if (path === "/api/notifications/routes" && method === "GET") {
      return route.fulfill({
        status: 200,
        json: [
          { route_id: "route-slack", name: "Slack Alerts", channel: "slack", target: "***", enabled: true, min_severity: 5, dedup_minutes: 60 },
          { route_id: "route-jira", name: "Jira Support", channel: "jira", target: "***", config: { project_key: "SEC" }, enabled: true, min_severity: 5, dedup_minutes: 60 },
          { route_id: "route-sn", name: "ServiceNow", channel: "servicenow", target: "***", enabled: true, min_severity: 5, dedup_minutes: 60 },
        ],
      });
    }
    if (path === "/api/cases/case-a/tickets" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(links.length) }, json: links });
    }
    if (path === "/api/cases/case-a/tickets" && method === "POST") {
      captured.ticket = request.postDataJSON();
      const created = {
        link_id: "link-2",
        case_id: "case-a",
        provider: "jira",
        route_id: "route-jira",
        external_key: "SEC-43",
        external_url: "https://jira.example/browse/SEC-43",
        external_status: "In Progress",
        external_status_category: "open",
        created_by: "admin",
        created_at: "2027-01-11T00:00:00Z",
        updated_at: "2027-01-11T00:00:00Z",
      };
      links = [...links, created];
      return route.fulfill({ status: 201, json: created });
    }
    if (path === "/api/cases/case-a/tickets/link-2/push" && method === "POST") {
      captured.push = "link-2";
      const updated = {
        ...links.find(item => item.link_id === "link-2"),
        external_status: "In Progress",
        external_status_category: "open",
        last_synced_at: "2027-01-11T00:30:00Z",
      };
      links = links.map(item => item.link_id === "link-2" ? updated : item);
      return route.fulfill({ status: 200, json: { status: "pushed", case_status: caseRow.status, link: updated } });
    }
    if (path === "/api/cases/case-a/tickets/link-2/sync" && method === "POST") {
      captured.sync = "link-2";
      caseRow.status = "resolved";
      const updated = {
        ...links.find(item => item.link_id === "link-2"),
        external_status: "Done",
        external_status_category: "done",
        last_synced_at: "2027-01-11T01:00:00Z",
      };
      links = links.map(item => item.link_id === "link-2" ? updated : item);
      return route.fulfill({ status: 200, json: { link: updated, case_status: "resolved", case_status_changed: true } });
    }
    if (path === "/api/cases/case-a/tickets/link-2" && method === "DELETE") {
      captured.unlink = "link-2";
      links = links.filter(item => item.link_id !== "link-2");
      return route.fulfill({ status: 200, json: { deleted: true, link_id: "link-2" } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());
  await expect(page.getByTestId("case-case-a")).toContainText("Case A");

  await page.getByRole("button", { name: "Tickets for Case A" }).click();
  const panel = page.getByTestId("case-tickets-panel");
  await expect(panel).toBeVisible();
  await expect(page.getByTestId("ticket-link-1")).toContainText("SEC-42");
  await expect(page.getByTestId("ticket-link-1")).toContainText("Done (done)");

  await page.getByLabel("External ticket key (optional)").fill("SEC-43");
  await page.getByRole("button", { name: "Create or link ticket" }).click();
  await expect(page.getByText("Linked jira ticket SEC-43.")).toBeVisible();
  expect(captured.ticket).toEqual({ provider: "jira", route_id: "route-jira", external_key: "SEC-43" });
  await expect(page.getByTestId("ticket-link-2")).toContainText("SEC-43");

  await page.getByRole("button", { name: "Push case status to ticket SEC-43" }).click();
  await expect(page.getByText("Pushed case status in_progress to jira SEC-43.")).toBeVisible();
  expect(captured.push).toBe("link-2");

  await page.getByRole("button", { name: "Sync ticket SEC-43" }).click();
  await expect(page.getByText("Synced jira SEC-43: Done — case status is now resolved.")).toBeVisible();
  expect(captured.sync).toBe("link-2");
  await expect(page.getByTestId("ticket-link-2")).toContainText("Done (done)");

  await page.getByRole("button", { name: "Unlink ticket SEC-43" }).click();
  await expect(page.getByText("Unlinked jira ticket SEC-43.")).toBeVisible();
  expect(captured.unlink).toBe("link-2");
  await expect(page.getByTestId("ticket-link-2")).toHaveCount(0);

  await page.getByRole("button", { name: "Close case tickets" }).click();
  await expect(page.getByTestId("case-tickets-panel")).toHaveCount(0);
});
