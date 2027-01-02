import { expect, test } from "@playwright/test";

test("SOC cases use server-side limit/offset pagination", async ({ page }) => {
  const allCases = Array.from({ length: 60 }, (_, index) => ({
    case_id: `case-p${index + 1}`,
    tenant_id: "tenant-a",
    title: `Paged case ${index + 1}`,
    summary: "Server-paginated case",
    status: "new",
    priority: "high",
    queue: "triage",
    assignee: "alice",
    overdue: false,
    escalation_count: 0,
    finding_ids: [] as string[],
    created_by: "alice",
    updated_by: "alice",
    created_at: "2027-01-10T00:00:00Z",
    updated_at: "2027-01-10T00:00:00Z",
  }));
  const listQueries: string[] = [];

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
    if (path === "/api/cases/sla-policies") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/cases/approval-policy") return route.fulfill({ status: 200, json: { required_approvals: 1, configured: false } });
    if (path === "/api/cases/assignment-rules") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/cases" && method === "GET") {
      listQueries.push(url.search);
      const limit = Number(url.searchParams.get("limit") || "25");
      const offset = Number(url.searchParams.get("offset") || "0");
      const status = url.searchParams.get("status") || "";
      const priority = url.searchParams.get("priority") || "";
      const filtered = allCases.filter(item => (!status || item.status === status) && (!priority || item.priority === priority));
      return route.fulfill({
        status: 200,
        headers: { "X-Total-Count": String(filtered.length) },
        json: filtered.slice(offset, offset + limit),
      });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());

  await expect(page.getByRole("heading", { name: "SOC Cases" })).toBeVisible();
  const pagination = page.getByTestId("cases-pagination");
  await expect(pagination).toContainText("Showing 1–25 of 60 case(s)");
  await expect(pagination).toContainText("Page 1 of 3");
  await expect(page.getByTestId("case-case-p1")).toBeVisible();
  await expect(page.getByTestId("case-case-p26")).toHaveCount(0);
  expect(listQueries[0]).toContain("limit=25");
  expect(listQueries[0]).toContain("offset=0");

  await page.getByRole("button", { name: "Next cases page" }).click();
  await expect(pagination).toContainText("Showing 26–50 of 60 case(s)");
  await expect(pagination).toContainText("Page 2 of 3");
  await expect(page.getByTestId("case-case-p26")).toBeVisible();
  await expect(page.getByTestId("case-case-p1")).toHaveCount(0);
  expect(listQueries[listQueries.length - 1]).toContain("offset=25");

  await page.getByRole("button", { name: "Next cases page" }).click();
  await expect(pagination).toContainText("Showing 51–60 of 60 case(s)");
  await expect(pagination).toContainText("Page 3 of 3");
  await expect(page.getByRole("button", { name: "Next cases page" })).toBeDisabled();
  expect(listQueries[listQueries.length - 1]).toContain("offset=50");

  await page.getByRole("button", { name: "Previous cases page" }).click();
  await expect(pagination).toContainText("Page 2 of 3");
  expect(listQueries[listQueries.length - 1]).toContain("offset=25");

  // Changing a filter resets the offset back to the first page.
  await page.getByLabel("Filter cases by status").selectOption("new");
  await expect(pagination).toContainText("Showing 1–25 of 60 case(s)");
  expect(listQueries[listQueries.length - 1]).toContain("offset=0");
  expect(listQueries[listQueries.length - 1]).toContain("status=new");
});
