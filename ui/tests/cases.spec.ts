import { expect, test } from "@playwright/test";

test("Cases tab triages, edits and deletes SOC cases", async ({ page }) => {
  const cases = [
    {
      case_id: "case-1",
      tenant_id: "default",
      title: "Legacy RSA exposure",
      summary: "Triage host",
      status: "new",
      priority: "high",
      queue: "triage",
      assignee: "alice",
      due_at: "2020-01-01T00:00:00Z",
      overdue: true,
      escalated_at: "2027-01-11T00:00:00Z",
      escalation_count: 2,
      finding_ids: ["f-1"],
      created_by: "alice",
      updated_by: "alice",
      created_at: "2027-01-10T00:00:00Z",
      updated_at: "2027-01-10T00:00:00Z",
    },
  ];
  const captured: Record<string, unknown> = { list: [] as string[] };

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
      (captured.list as string[]).push(url.search);
      const status = url.searchParams.get("status") || "";
      const priority = url.searchParams.get("priority") || "";
      const filtered = cases.filter(item => (!status || item.status === status) && (!priority || item.priority === priority));
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(filtered.length) }, json: filtered });
    }
    if (path === "/api/cases" && method === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      captured.create = body;
      const saved = {
        case_id: "case-3",
        tenant_id: "default",
        title: String(body.title),
        summary: String(body.summary || ""),
        status: String(body.status),
        priority: String(body.priority),
        queue: String(body.queue),
        assignee: String(body.assignee || ""),
        due_at: body.due_at ? String(body.due_at) : undefined,
        overdue: false,
        escalation_count: 0,
        finding_ids: body.finding_ids as string[],
        created_by: "admin",
        updated_by: "admin",
        created_at: "2027-01-21T00:00:00Z",
        updated_at: "2027-01-21T00:00:00Z",
      };
      cases.push(saved);
      return route.fulfill({ status: 201, json: saved });
    }
    if (path.startsWith("/api/cases/") && method === "PUT") {
      const id = path.slice("/api/cases/".length);
      const body = request.postDataJSON() as Record<string, unknown>;
      captured.update = { id, ...body };
      const entry = cases.find(item => item.case_id === id);
      if (!entry) return route.fulfill({ status: 404, json: { error: "case not found" } });
      entry.title = String(body.title);
      entry.summary = String(body.summary || "");
      entry.status = String(body.status);
      entry.priority = String(body.priority);
      entry.queue = String(body.queue);
      entry.assignee = String(body.assignee || "");
      entry.due_at = body.due_at ? String(body.due_at) : undefined;
      entry.finding_ids = body.finding_ids as string[];
      entry.updated_by = "admin";
      return route.fulfill({ status: 200, json: entry });
    }
    if (path.startsWith("/api/cases/") && method === "DELETE") {
      const id = path.slice("/api/cases/".length);
      captured.delete = id;
      const index = cases.findIndex(item => item.case_id === id);
      if (index >= 0) cases.splice(index, 1);
      return route.fulfill({ status: 200, json: { deleted: true, case_id: id } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());

  await expect(page.getByRole("heading", { name: "SOC Cases" })).toBeVisible();
  const table = page.getByRole("table", { name: "SOC cases" });
  const existing = page.getByTestId("case-case-1");
  await expect(existing).toContainText("Legacy RSA exposure");
  await expect(existing).toContainText("Overdue");
  await expect(existing).toContainText("Escalated 2x");
  await expect(existing).toContainText("triage");

  await page.getByLabel("Filter cases by priority").selectOption("critical");
  await expect(page.getByText("No cases.")).toBeVisible();
  expect((captured.list as string[]).some(query => query.includes("priority=critical"))).toBe(true);
  await page.getByLabel("Filter cases by priority").selectOption("");
  await expect(existing).toBeVisible();

  await page.getByLabel("Case title").fill("Investigate TLS 1.1");
  await page.getByLabel("Case summary").fill("Edge host still allows TLS 1.1");
  await page.getByLabel("Case priority").selectOption("critical");
  await page.getByLabel("Case queue").fill("incident");
  await page.getByLabel("Case assignee").fill("bob");
  await page.getByLabel("Case due at").fill("2030-06-01T09:00");
  await page.getByLabel("Case finding IDs").fill("f-1, f-2");
  await page.getByRole("button", { name: "Create case" }).click();

  await expect(page.getByText('Case "Investigate TLS 1.1" created.')).toBeVisible();
  await expect(page.getByTestId("case-case-3")).toContainText("Investigate TLS 1.1");
  expect(captured.create).toMatchObject({
    title: "Investigate TLS 1.1",
    summary: "Edge host still allows TLS 1.1",
    status: "new",
    priority: "critical",
    queue: "incident",
    assignee: "bob",
    finding_ids: ["f-1", "f-2"],
  });
  expect(Date.parse(String((captured.create as Record<string, unknown>).due_at))).toBeGreaterThan(Date.now());

  await page.getByLabel("Case status for Investigate TLS 1.1").selectOption("in_progress");
  await expect(page.getByText('Case "Investigate TLS 1.1" marked in progress.')).toBeVisible();
  expect(captured.update).toMatchObject({ id: "case-3", status: "in_progress", title: "Investigate TLS 1.1" });

  await page.getByRole("button", { name: "Edit case Legacy RSA exposure" }).click();
  await expect(page.getByLabel("Case title")).toHaveValue("Legacy RSA exposure");
  await page.getByLabel("Case assignee").fill("carol");
  await page.getByLabel("Case status", { exact: true }).selectOption("pending_approval");
  await page.getByRole("button", { name: "Update case" }).click();
  await expect(page.getByText('Case "Legacy RSA exposure" updated.')).toBeVisible();
  expect(captured.update).toMatchObject({ id: "case-1", status: "pending_approval", assignee: "carol" });
  await expect(page.getByTestId("case-case-1")).toContainText("carol");

  await page.getByRole("button", { name: "Delete case Investigate TLS 1.1" }).click();
  await expect(page.getByText('Case "Investigate TLS 1.1" deleted.')).toBeVisible();
  await expect(page.getByTestId("case-case-3")).toHaveCount(0);
  expect(captured.delete).toBe("case-3");
});

test("Viewer role sees SOC cases without management controls", async ({ page }) => {
  const cases = [
    {
      case_id: "case-view",
      tenant_id: "default",
      title: "Shared incident",
      summary: "Read only case",
      status: "triaged",
      priority: "medium",
      queue: "triage",
      assignee: "alice",
      overdue: false,
      finding_ids: [],
      created_by: "alice",
      updated_by: "alice",
      created_at: "2027-01-10T00:00:00Z",
      updated_at: "2027-01-10T00:00:00Z",
    },
  ];
  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/cases") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: cases });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => localStorage.setItem("janus_role", "viewer"));
  await page.reload();
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());

  await expect(page.getByRole("heading", { name: "SOC Cases" })).toBeVisible();
  await expect(page.getByTestId("case-case-view")).toContainText("Shared incident");
  await expect(page.getByLabel("Case title")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Edit case Shared incident" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Delete case Shared incident" })).toHaveCount(0);
  await expect(page.getByText("Operator or admin role is required to create, update or delete cases.")).toBeVisible();
});
