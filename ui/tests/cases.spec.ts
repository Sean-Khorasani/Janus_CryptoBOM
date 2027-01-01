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

test("Cases tab merges duplicate cases into a target case", async ({ page }) => {
  const cases = [
    {
      case_id: "case-target",
      tenant_id: "default",
      title: "Primary incident",
      summary: "Main investigation",
      status: "new",
      priority: "high",
      queue: "incident",
      assignee: "alice",
      overdue: false,
      finding_ids: ["f-1"],
      created_by: "alice",
      updated_by: "alice",
      created_at: "2027-01-10T00:00:00Z",
      updated_at: "2027-01-10T00:00:00Z",
    },
    {
      case_id: "case-source",
      tenant_id: "default",
      title: "Duplicate incident",
      summary: "Same host reported twice",
      status: "triaged",
      priority: "medium",
      queue: "triage",
      assignee: "bob",
      overdue: false,
      finding_ids: ["f-2"],
      created_by: "bob",
      updated_by: "bob",
      created_at: "2027-01-10T00:00:00Z",
      updated_at: "2027-01-10T00:00:00Z",
    },
  ] as Array<Record<string, unknown>>;
  let mergeCapture: Record<string, unknown> | null = null;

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
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(cases.length) }, json: cases });
    }
    if (path.startsWith("/api/cases/") && path.endsWith("/merge") && method === "POST") {
      const sourceID = path.slice("/api/cases/".length, -"/merge".length);
      const body = request.postDataJSON() as { target_case_id: string };
      mergeCapture = { source: sourceID, ...body };
      const source = cases.find(item => item.case_id === sourceID);
      const target = cases.find(item => item.case_id === body.target_case_id);
      if (!source || !target) return route.fulfill({ status: 404, json: { error: "case not found" } });
      const merged = Array.from(new Set([...(target.finding_ids as string[]), ...(source.finding_ids as string[])]));
      target.finding_ids = merged;
      source.status = "closed";
      source.merged_into_case_id = String(target.case_id);
      source.merged_at = "2027-01-22T00:00:00Z";
      return route.fulfill({ status: 200, json: { target, source } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());

  await expect(page.getByTestId("case-case-target")).toBeVisible();
  await expect(page.getByTestId("case-case-source")).toBeVisible();

  await page.getByLabel("Merge target for Duplicate incident").selectOption("case-target");
  await page.getByRole("button", { name: "Merge case Duplicate incident" }).click();
  await expect(page.getByText('Case "Duplicate incident" merged into "Primary incident".')).toBeVisible();
  expect(mergeCapture).toEqual({ source: "case-source", target_case_id: "case-target" });

  await expect(page.getByTestId("case-case-source")).toContainText("Merged into Primary incident");
  await expect(page.getByLabel("Case status for Duplicate incident")).toHaveValue("closed");
  await expect(page.getByLabel("Merge target for Duplicate incident")).toHaveCount(0);
  await expect(page.getByTestId("case-findings-case-target")).toHaveText("2");
});

test("Admin approves and rejects pending SOC cases with separation of duties", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-approver");
    localStorage.setItem("janus_role", "admin");
  });
  const makeCase = (id: string, title: string, createdBy: string) => ({
    case_id: id,
    tenant_id: "default",
    title,
    summary: "Approval test case",
    status: "pending_approval",
    priority: "high",
    queue: "incident",
    assignee: "alice",
    overdue: false,
    finding_ids: [],
    created_by: createdBy,
    updated_by: createdBy,
    created_at: "2027-01-10T00:00:00Z",
    updated_at: "2027-01-10T00:00:00Z",
  });
  const cases = [
    makeCase("case-a", "Alice pending case", "alice"),
    makeCase("case-b", "Bob pending case", "bob"),
    makeCase("case-self", "Self pending case", "admin-approver"),
  ];
  const approvals: Record<string, unknown>[] = [];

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
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(cases.length) }, json: cases });
    }
    if (path.startsWith("/api/cases/") && path.endsWith("/approval") && method === "POST") {
      const id = path.slice("/api/cases/".length, -"/approval".length);
      const body = request.postDataJSON() as { decision: string; note?: string };
      approvals.push({ id, ...body });
      const entry = cases.find(item => item.case_id === id);
      if (!entry) return route.fulfill({ status: 404, json: { error: "case not found" } });
      Object.assign(entry, {
        status: body.decision === "approve" ? "resolved" : "in_progress",
        approval_decision: body.decision === "approve" ? "approved" : "rejected",
        approval_by: "admin-approver",
        approval_at: "2027-01-22T00:00:00Z",
        approval_note: body.note || "",
      });
      return route.fulfill({ status: 200, json: entry });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());

  await expect(page.getByTestId("case-case-self")).toContainText("Awaiting another admin");
  await expect(page.getByRole("button", { name: "Approve case Self pending case" })).toHaveCount(0);

  await page.getByLabel("Approval note for Alice pending case").fill("Approved change window");
  await page.getByRole("button", { name: "Approve case Alice pending case" }).click();
  await expect(page.getByText('Case "Alice pending case" approved.')).toBeVisible();
  await expect(page.getByLabel("Case status for Alice pending case")).toHaveValue("resolved");
  await expect(page.getByTestId("case-case-a")).toContainText("Approved by admin-approver");
  await expect(page.getByTestId("case-case-a")).toContainText("Approved change window");
  expect(approvals[0]).toEqual({ id: "case-a", decision: "approve", note: "Approved change window" });

  await page.getByLabel("Approval note for Bob pending case").fill("Need more evidence");
  await page.getByRole("button", { name: "Reject case Bob pending case" }).click();
  await expect(page.getByText('Case "Bob pending case" rejected.')).toBeVisible();
  await expect(page.getByLabel("Case status for Bob pending case")).toHaveValue("in_progress");
  await expect(page.getByTestId("case-case-b")).toContainText("Rejected by admin-approver");
  await expect(page.getByTestId("case-case-b")).toContainText("Need more evidence");
  expect(approvals[1]).toEqual({ id: "case-b", decision: "reject", note: "Need more evidence" });
});

test("Cases tab manages case evidence notes and links", async ({ page }) => {
  const cases = [
    {
      case_id: "case-a",
      tenant_id: "default",
      title: "Case A",
      summary: "Evidence test case",
      status: "new",
      priority: "high",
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
  const evidence = [
    {
      evidence_id: "ev-1",
      case_id: "case-a",
      kind: "note",
      label: "Analyst note",
      content: "Initial observation",
      created_by: "alice",
      created_at: "2027-01-10T00:00:00Z",
    },
  ] as Array<Record<string, unknown>>;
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
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(cases.length) }, json: cases });
    }
    if (path === "/api/cases/case-a/evidence" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(evidence.length) }, json: evidence });
    }
    if (path === "/api/cases/case-a/evidence" && method === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      captured.create = body;
      const saved = {
        evidence_id: "ev-2",
        case_id: "case-a",
        kind: String(body.kind),
        label: String(body.label || ""),
        content: String(body.content),
        created_by: "admin",
        created_at: "2027-01-22T00:00:00Z",
      };
      evidence.push(saved);
      return route.fulfill({ status: 201, json: saved });
    }
    if (path.startsWith("/api/case-evidence/") && method === "DELETE") {
      const id = decodeURIComponent(path.slice("/api/case-evidence/".length));
      captured.delete = id;
      const idx = evidence.findIndex(item => item.evidence_id === id);
      if (idx < 0) return route.fulfill({ status: 404, json: { error: "case evidence not found" } });
      evidence.splice(idx, 1);
      return route.fulfill({ status: 200, json: { deleted: true, evidence_id: id } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());

  await page.getByRole("button", { name: "Evidence for Case A" }).click();
  const panel = page.getByTestId("case-evidence-panel");
  await expect(panel).toBeVisible();
  const evidenceList = page.getByRole("list", { name: "Evidence items for Case A" });
  await expect(evidenceList).toContainText("note: Analyst note");
  await expect(evidenceList).toContainText("Initial observation");

  await page.getByLabel("Evidence kind").selectOption("link");
  await page.getByLabel("Evidence label").fill("Ticket");
  await page.getByLabel("Evidence content").fill("https://tickets.example/INC-100");
  await page.getByRole("button", { name: "Add evidence" }).click();
  await expect(page.getByText('Evidence added to "Case A".')).toBeVisible();
  expect(captured.create).toEqual({ kind: "link", label: "Ticket", content: "https://tickets.example/INC-100" });
  await expect(page.getByTestId("evidence-ev-2")).toContainText("https://tickets.example/INC-100");

  await page.getByRole("button", { name: "Delete evidence ev-1" }).click();
  await expect(page.getByText("Evidence removed.")).toBeVisible();
  await expect(page.getByTestId("evidence-ev-1")).toHaveCount(0);
  expect(captured.delete).toBe("ev-1");

  await page.getByRole("button", { name: "Close case evidence" }).click();
  await expect(page.getByTestId("case-evidence-panel")).toHaveCount(0);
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
