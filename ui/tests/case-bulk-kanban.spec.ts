import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

async function scanSerious(page: Page, label: string) {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  const serious = results.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(
    serious,
    `${label} accessibility violations:\n` + serious.map(v => `${v.id} (${v.impact}): ${v.nodes.slice(0, 5).map(n => `${n.target.join(" ")} HTML=${(n.html || "").slice(0, 300)}`).join(" ; ")}`).join("\n"),
  ).toEqual([]);
}

type MockCase = {
  case_id: string;
  tenant_id: string;
  title: string;
  summary: string;
  status: string;
  priority: string;
  queue: string;
  assignee: string;
  due_at?: string;
  overdue: boolean;
  escalated_at?: string;
  escalation_count: number;
  finding_ids: string[];
  created_by: string;
  updated_by: string;
  created_at: string;
  updated_at: string;
};

function seedCases(): MockCase[] {
  return [
    {
      case_id: "case-1", tenant_id: "default", title: "Legacy RSA exposure", summary: "Triage host",
      status: "new", priority: "high", queue: "triage", assignee: "alice",
      due_at: "2020-01-01T00:00:00Z", overdue: true, escalated_at: "2027-01-11T00:00:00Z",
      escalation_count: 2, finding_ids: ["f-1"], created_by: "alice", updated_by: "alice",
      created_at: "2027-01-10T00:00:00Z", updated_at: "2027-01-10T00:00:00Z",
    },
    {
      case_id: "case-2", tenant_id: "default", title: "Weak hash", summary: "SHA-1 signature",
      status: "triaged", priority: "medium", queue: "incident", assignee: "bob",
      overdue: false, escalation_count: 0, finding_ids: ["f-2"], created_by: "bob", updated_by: "bob",
      created_at: "2027-01-11T00:00:00Z", updated_at: "2027-01-11T00:00:00Z",
    },
    {
      case_id: "case-3", tenant_id: "default", title: "TLS 1.1 still allowed", summary: "Edge proxy",
      status: "in_progress", priority: "critical", queue: "triage", assignee: "",
      overdue: false, escalation_count: 0, finding_ids: ["f-3"], created_by: "carol", updated_by: "carol",
      created_at: "2027-01-12T00:00:00Z", updated_at: "2027-01-12T00:00:00Z",
    },
  ];
}

async function installRoutes(page: Page, cases: MockCase[], captured: Record<string, unknown>) {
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
      const status = url.searchParams.get("status") || "";
      const priority = url.searchParams.get("priority") || "";
      const filtered = cases.filter(item => (!status || item.status === status) && (!priority || item.priority === priority));
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(filtered.length) }, json: filtered });
    }
    if (path === "/api/cases/bulk-update" && method === "POST") {
      const body = request.postDataJSON() as { case_ids: string[]; status?: string; priority?: string; assignee?: string };
      (captured.bulkUpdates as Array<Record<string, unknown>>).push(body);
      let updated = 0;
      for (const id of body.case_ids) {
        const entry = cases.find(item => item.case_id === id);
        if (!entry) continue;
        if (body.status !== undefined) entry.status = body.status;
        if (body.priority !== undefined) entry.priority = body.priority;
        if (body.assignee !== undefined) entry.assignee = body.assignee;
        entry.updated_by = "operator-a";
        updated++;
      }
      return route.fulfill({ status: 200, json: { updated, case_ids: body.case_ids } });
    }
    if (path.startsWith("/api/cases/") && method === "PUT") {
      const id = decodeURIComponent(path.slice("/api/cases/".length));
      const body = request.postDataJSON() as Record<string, unknown>;
      (captured.moves as Array<Record<string, unknown>>).push({ id, ...body });
      const entry = cases.find(item => item.case_id === id);
      if (!entry) return route.fulfill({ status: 404, json: { error: "case not found" } });
      entry.status = String(body.status);
      entry.priority = String(body.priority);
      entry.queue = String(body.queue);
      entry.assignee = String(body.assignee || "");
      entry.updated_by = "operator-a";
      return route.fulfill({ status: 200, json: entry });
    }
    return route.fulfill({ status: 200, json: [] });
  });
}

test("Cases tab supports bulk updates and a Kanban board with move and drag", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "operator-a");
    localStorage.setItem("janus_role", "operator");
  });
  const cases = seedCases();
  const captured: Record<string, unknown> = { bulkUpdates: [] as Array<Record<string, unknown>>, moves: [] as Array<Record<string, unknown>> };
  await installRoutes(page, cases, captured);

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());
  await expect(page.getByRole("heading", { name: "SOC Cases" })).toBeVisible();
  await expect(page.getByTestId("case-case-1")).toBeVisible();

  // Bulk bar hidden until selection; select two cases and apply multi-field update.
  await expect(page.getByTestId("case-bulk-bar")).toHaveCount(0);
  await page.getByLabel("Select case Legacy RSA exposure").check();
  await page.getByLabel("Select case Weak hash").check();
  await expect(page.getByTestId("case-bulk-bar")).toBeVisible();
  await expect(page.getByTestId("case-bulk-count")).toHaveText("2 selected");
  await scanSerious(page, "cases table with bulk action bar");

  await page.getByLabel("Bulk status").selectOption("in_progress");
  await page.getByLabel("Bulk priority").selectOption("critical");
  await page.getByLabel("Bulk assignee").fill("dana");
  await page.getByRole("button", { name: "Apply bulk update" }).click();
  await expect(page.getByText("Bulk updated 2 cases.")).toBeVisible();

  const bulkUpdates = captured.bulkUpdates as Array<Record<string, unknown>>;
  expect(bulkUpdates).toHaveLength(1);
  expect(bulkUpdates[0]).toEqual({ case_ids: ["case-1", "case-2"], status: "in_progress", priority: "critical", assignee: "dana" });
  await expect(page.getByTestId("case-case-1")).toContainText("critical");
  await expect(page.getByTestId("case-case-1")).toContainText("dana");
  await expect(page.getByLabel("Case status for Legacy RSA exposure")).toHaveValue("in_progress");
  await expect(page.getByTestId("case-case-2")).toContainText("dana");
  await expect(page.getByTestId("case-bulk-bar")).toHaveCount(0);

  // Clear assignee checkbox sends an explicit empty assignee.
  await page.getByLabel("Select case Legacy RSA exposure").check();
  await page.getByLabel("Clear assignee").check();
  await expect(page.getByLabel("Bulk assignee")).toBeDisabled();
  await page.getByRole("button", { name: "Apply bulk update" }).click();
  await expect(page.getByText("Bulk updated 1 case.")).toBeVisible();
  expect(bulkUpdates[1]).toEqual({ case_ids: ["case-1"], assignee: "" });
  await expect(page.getByTestId("case-case-1")).toContainText("-");

  // Select-all toggle selects every visible case, then clears.
  await page.getByLabel("Select all visible cases").check();
  await expect(page.getByTestId("case-bulk-count")).toHaveText("3 selected");
  await page.getByRole("button", { name: "Clear selection" }).click();
  await expect(page.getByTestId("case-bulk-bar")).toHaveCount(0);

  // Switch to Kanban board grouped by status.
  await page.getByRole("button", { name: "Kanban", exact: true }).click();
  await expect(page.getByTestId("case-kanban")).toBeVisible();
  await expect(page.getByTestId("case-kanban-col-in_progress")).toContainText("Legacy RSA exposure");
  await expect(page.getByTestId("case-kanban-col-in_progress")).toContainText("Weak hash");
  await expect(page.getByTestId("case-kanban-col-in_progress")).toContainText("TLS 1.1 still allowed");
  await expect(page.getByTestId("kanban-case-case-3")).toContainText("critical");
  await expect(page.getByTestId("case-kanban-col-closed")).toContainText("No cases.");
  await scanSerious(page, "cases kanban board");

  // Move via the accessible selector.
  await page.getByLabel("Move case TLS 1.1 still allowed").selectOption("resolved");
  await expect(page.getByTestId("case-kanban-col-resolved")).toContainText("TLS 1.1 still allowed");
  await expect(page.getByTestId("case-kanban-col-in_progress")).not.toContainText("TLS 1.1 still allowed");
  expect((captured.moves as Array<Record<string, unknown>>)[0]).toMatchObject({ id: "case-3", status: "resolved", priority: "critical", queue: "triage" });
  await expect(page.getByText('Case "TLS 1.1 still allowed" marked resolved.')).toBeVisible();

  // Drag a card to another column (HTML5 drag and drop).
  await page.getByTestId("kanban-case-case-1").dragTo(page.getByTestId("case-kanban-col-closed"));
  await expect(page.getByTestId("case-kanban-col-closed")).toContainText("Legacy RSA exposure");
  const moves = captured.moves as Array<Record<string, unknown>>;
  expect(moves.some(move => move.id === "case-1" && move.status === "closed")).toBe(true);

  // Switch back to table view; data reflects Kanban moves.
  await page.getByRole("button", { name: "Table", exact: true }).click();
  await expect(page.getByRole("table", { name: "SOC cases" })).toBeVisible();
  await expect(page.getByLabel("Case status for Legacy RSA exposure")).toHaveValue("closed");
  await expect(page.getByLabel("Case status for TLS 1.1 still allowed")).toHaveValue("resolved");
});

test("Viewers see bulk controls hidden and a read-only Kanban board", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "viewer-a");
    localStorage.setItem("janus_role", "viewer");
  });
  const cases = seedCases();
  const captured: Record<string, unknown> = { bulkUpdates: [], moves: [] };
  await installRoutes(page, cases, captured);

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());
  await expect(page.getByTestId("case-case-1")).toBeVisible();

  await expect(page.getByLabel("Select case Legacy RSA exposure")).toHaveCount(0);
  await expect(page.getByLabel("Select all visible cases")).toHaveCount(0);
  await expect(page.getByTestId("case-bulk-bar")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Apply bulk update" })).toHaveCount(0);

  await page.getByRole("button", { name: "Kanban", exact: true }).click();
  await expect(page.getByTestId("case-kanban")).toBeVisible();
  await expect(page.getByTestId("kanban-case-case-1")).toBeVisible();
  await expect(page.getByLabel("Move case Legacy RSA exposure")).toHaveCount(0);
  await expect(page.getByText(/Drag a card to another column/)).toHaveCount(0);
});
