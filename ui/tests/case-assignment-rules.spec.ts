import { expect, test } from "@playwright/test";

const baseCase = {
  case_id: "case-auto",
  tenant_id: "default",
  title: "Unassigned case",
  summary: "Auto assignment test",
  status: "new",
  priority: "high",
  queue: "soc",
  assignee: "",
  overdue: false,
  finding_ids: [],
  created_by: "alice",
  updated_by: "alice",
  created_at: "2027-01-10T00:00:00Z",
  updated_at: "2027-01-10T00:00:00Z",
};

test("Cases tab configures queue assignment rules and auto-assigns cases", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-b");
    localStorage.setItem("janus_role", "admin");
  });
  let rules: Array<{ queue: string; assignees: string[]; updated_by?: string; updated_at?: string }> = [];
  const cases = [{ ...baseCase }];
  const captured: Record<string, unknown> = {};
  let cursor = 0;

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
    if (path === "/api/cases/assignment-rules") {
      if (method === "GET") return route.fulfill({ status: 200, headers: { "X-Total-Count": String(rules.length) }, json: rules });
    }
    if (path.startsWith("/api/cases/assignment-rules/")) {
      const queue = decodeURIComponent(path.slice("/api/cases/assignment-rules/".length));
      if (method === "PUT") {
        const body = request.postDataJSON() as { assignees: string[] };
        captured.put = { queue, body };
        if (!Array.isArray(body.assignees) || body.assignees.length === 0) {
          return route.fulfill({ status: 400, json: { error: "assignees must contain at least one username" } });
        }
        const saved = { queue, assignees: body.assignees, updated_by: "admin-b", updated_at: "2027-01-12T09:00:00Z" };
        const idx = rules.findIndex(rule => rule.queue === queue);
        if (idx >= 0) rules[idx] = saved; else rules.push(saved);
        rules = [...rules].sort((a, b) => a.queue.localeCompare(b.queue));
        return route.fulfill({ status: 200, json: saved });
      }
      if (method === "DELETE") {
        captured.delete = queue;
        const idx = rules.findIndex(rule => rule.queue === queue);
        if (idx < 0) return route.fulfill({ status: 404, json: { error: "assignment rule not found" } });
        rules.splice(idx, 1);
        return route.fulfill({ status: 200, json: { deleted: true, queue } });
      }
    }
    if (path === "/api/cases" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(cases.length) }, json: cases });
    }
    if (path === "/api/cases/case-auto/auto-assign" && method === "POST") {
      captured.autoAssign = true;
      const rule = rules.find(item => item.queue === cases[0].queue);
      if (!rule || rule.assignees.length === 0) return route.fulfill({ status: 409, json: { error: "no assignment rule for queue" } });
      const assignee = rule.assignees[cursor % rule.assignees.length];
      cursor++;
      cases[0] = { ...cases[0], assignee };
      return route.fulfill({ status: 200, json: cases[0] });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());
  await expect(page.getByRole("heading", { name: "SOC Cases" })).toBeVisible();
  const panel = page.getByTestId("case-assignment-rules-panel");
  await expect(panel).toContainText("Case assignment rules");
  await expect(page.getByRole("table", { name: "Case assignment rules" })).toContainText("No assignment rules.");

  await page.getByLabel("Assignment rule queue").fill("soc");
  await page.getByLabel("Assignment rule assignees").fill("alice, bob, alice");
  await page.getByRole("button", { name: "Save assignment rule" }).click();
  await expect(panel).toContainText("Assignment rule saved for soc.");
  expect(captured.put).toEqual({ queue: "soc", body: { assignees: ["alice", "bob"] } });
  const table = page.getByRole("table", { name: "Case assignment rules" });
  await expect(table).toContainText("soc");
  await expect(table).toContainText("alice, bob");
  await expect(table).toContainText("admin-b");

  await page.getByLabel("Assignment rule queue").fill("triage");
  await page.getByLabel("Assignment rule assignees").fill("");
  await page.getByRole("button", { name: "Save assignment rule" }).click();
  await expect(panel).toContainText("At least one assignee is required.");
  await page.getByLabel("Assignment rule assignees").fill("carol");
  await page.getByRole("button", { name: "Save assignment rule" }).click();
  await expect(panel).toContainText("Assignment rule saved for triage.");
  expect(captured.put).toEqual({ queue: "triage", body: { assignees: ["carol"] } });
  await expect(table.locator("tbody tr")).toHaveCount(2);

  await page.getByRole("button", { name: "Edit assignment rule soc" }).click();
  await expect(page.getByLabel("Assignment rule queue")).toHaveValue("soc");
  await expect(page.getByLabel("Assignment rule assignees")).toHaveValue("alice, bob");
  await page.getByLabel("Assignment rule assignees").fill("alice, bob, dana");
  await page.getByRole("button", { name: "Save assignment rule" }).click();
  await expect(panel).toContainText("Assignment rule saved for soc.");
  expect(captured.put).toEqual({ queue: "soc", body: { assignees: ["alice", "bob", "dana"] } });
  await expect(table).toContainText("alice, bob, dana");

  const caseRow = page.getByTestId("case-case-auto");
  await expect(caseRow).toContainText("-");
  await page.getByRole("button", { name: "Auto-assign case Unassigned case" }).click();
  await expect(page.getByText('Case "Unassigned case" assigned to alice.')).toBeVisible();
  expect(captured.autoAssign).toBe(true);
  await expect(caseRow).toContainText("alice");
  await expect(page.getByRole("button", { name: "Auto-assign case Unassigned case" })).toHaveCount(0);

  await page.getByRole("button", { name: "Delete assignment rule soc" }).click();
  await expect(panel).toContainText("Assignment rule removed for soc.");
  expect(captured.delete).toBe("soc");
  await expect(table.locator("tbody tr")).toHaveCount(1);
  await expect(table).toContainText("triage");
});

test("Viewer sees queue assignment rules read-only", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "viewer");
    localStorage.setItem("janus_role", "viewer");
  });
  await page.route("**/api/**", route => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/cases/sla-policies") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/cases/approval-policy") return route.fulfill({ status: 200, json: { required_approvals: 1, configured: false } });
    if (path === "/api/cases/assignment-rules") {
      return route.fulfill({
        status: 200,
        headers: { "X-Total-Count": "1" },
        json: [{ queue: "soc", assignees: ["alice", "bob"], updated_by: "admin-b", updated_at: "2027-01-12T09:00:00Z" }],
      });
    }
    if (path === "/api/cases" && route.request().method() === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [{ ...baseCase }] });
    }
    return route.fulfill({ status: 200, json: [] });
  });
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());
  const panel = page.getByTestId("case-assignment-rules-panel");
  await expect(panel).toContainText("soc");
  await expect(panel).toContainText("alice, bob");
  await expect(panel).toContainText("Admin role is required to manage assignment rules.");
  await expect(page.getByLabel("Assignment rule queue")).toHaveCount(0);
  await expect(page.getByLabel("Assignment rule assignees")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Save assignment rule" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Delete assignment rule soc" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Auto-assign case Unassigned case" })).toHaveCount(0);
});
