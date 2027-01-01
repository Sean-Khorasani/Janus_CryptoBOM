import { expect, test } from "@playwright/test";

type ApprovalVote = { approver: string; decision: string; note?: string; created_at: string };
type MockCase = Record<string, unknown> & {
  case_id: string;
  status: string;
  approval_count?: number;
  approval_required?: number;
  approvals?: ApprovalVote[];
};

const baseCase = (): MockCase => ({
  case_id: "case-chain",
  tenant_id: "default",
  title: "Chain approval",
  summary: "Two-admin chain test",
  status: "pending_approval",
  priority: "high",
  queue: "incident",
  assignee: "alice",
  overdue: false,
  finding_ids: [],
  created_by: "alice",
  updated_by: "alice",
  created_at: "2027-01-10T00:00:00Z",
  updated_at: "2027-01-10T00:00:00Z",
  approval_count: 0,
  approval_required: 1,
  approvals: [],
});

test("Cases tab configures approval-chain policy and records a partial admin approval", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-b");
    localStorage.setItem("janus_role", "admin");
  });
  let policy = { required_approvals: 1, configured: false };
  const entry = baseCase();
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
    if (path === "/api/cases/sla-policies") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/cases/approval-policy") {
      if (method === "GET") return route.fulfill({ status: 200, json: policy });
      if (method === "PUT") {
        const body = request.postDataJSON() as { required_approvals: number };
        captured.put = body;
        if (!Number.isInteger(body.required_approvals) || body.required_approvals < 1 || body.required_approvals > 5) {
          return route.fulfill({ status: 400, json: { error: "required_approvals must be between 1 and 5" } });
        }
        policy = { required_approvals: body.required_approvals, configured: true };
        entry.approval_required = body.required_approvals;
        return route.fulfill({ status: 200, json: { ...policy, updated_by: "admin-b", updated_at: "2027-01-12T09:00:00Z" } });
      }
      if (method === "DELETE") {
        captured.delete = true;
        policy = { required_approvals: 1, configured: false };
        entry.approval_required = 1;
        return route.fulfill({ status: 200, json: { deleted: true, tenant_id: "default" } });
      }
    }
    if (path === "/api/cases" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [entry] });
    }
    if (path === "/api/cases/case-chain/approval" && method === "POST") {
      const body = request.postDataJSON() as { decision: string; note?: string };
      captured.approval = body;
      const votes = entry.approvals || [];
      if (votes.some(vote => vote.approver === "admin-b")) {
        return route.fulfill({ status: 409, json: { error: "approver has already voted on this case" } });
      }
      votes.push({ approver: "admin-b", decision: body.decision, note: body.note || "", created_at: "2027-01-12T09:05:00Z" });
      entry.approvals = votes;
      entry.approval_count = votes.length;
      entry.approval_required = policy.required_approvals;
      if (body.decision === "reject") {
        entry.status = "in_progress";
        entry.approval_decision = "rejected";
        entry.approval_by = "admin-b";
        entry.approval_note = body.note || "";
      } else if (votes.length >= policy.required_approvals) {
        entry.status = "resolved";
        entry.approval_decision = "approved";
        entry.approval_by = "admin-b";
        entry.approval_note = body.note || "";
      }
      return route.fulfill({ status: 200, json: entry });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());
  await expect(page.getByRole("heading", { name: "SOC Cases" })).toBeVisible();
  const panel = page.getByTestId("case-approval-policy-panel");
  await expect(panel).toContainText("Case approval chain");
  await expect(panel).toContainText("default");
  await expect(page.getByLabel("Required case approvals")).toHaveValue("1");
  await expect(page.getByTestId("case-approval-progress-case-chain")).toHaveText("Approvals 0 of 1");

  await page.getByLabel("Required case approvals").fill("6");
  await page.getByRole("button", { name: "Save approval policy" }).click();
  await expect(page.getByText("required_approvals must be between 1 and 5")).toBeVisible();

  await page.getByLabel("Required case approvals").fill("2");
  await page.getByRole("button", { name: "Save approval policy" }).click();
  await expect(page.getByText("Approval policy saved.")).toBeVisible();
  expect(captured.put).toEqual({ required_approvals: 2 });
  await expect(panel).toContainText("configured");
  await expect(panel).toContainText("updated by admin-b");
  await expect(page.getByTestId("case-approval-progress-case-chain")).toHaveText("Approvals 0 of 2");
  await expect(page.getByRole("button", { name: "Reset approval policy" })).toBeVisible();

  await page.getByLabel("Approval note for Chain approval").fill("First sign-off");
  await page.getByRole("button", { name: "Approve case Chain approval" }).click();
  await expect(page.getByText('Approval recorded for "Chain approval" (1 of 2).')).toBeVisible();
  expect(captured.approval).toEqual({ decision: "approve", note: "First sign-off" });
  await expect(page.getByTestId("case-approval-progress-case-chain")).toHaveText("Approvals 1 of 2");
  await expect(page.getByTestId("case-case-chain")).toContainText("admin-b: approve (First sign-off)");
  await expect(page.getByTestId("case-case-chain")).toContainText("Your vote recorded; awaiting another admin");
  await expect(page.getByRole("button", { name: "Approve case Chain approval" })).toHaveCount(0);
  await expect(page.getByLabel("Case status for Chain approval")).toHaveValue("pending_approval");

  await page.getByRole("button", { name: "Reset approval policy" }).click();
  await expect(page.getByText("Approval policy reset to default.")).toBeVisible();
  expect(captured.delete).toBe(true);
  await expect(panel).toContainText("default");
  await expect(page.getByLabel("Required case approvals")).toHaveValue("1");
  await expect(page.getByRole("button", { name: "Reset approval policy" })).toHaveCount(0);
});

test("Second distinct admin completes a two-approval chain", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-c");
    localStorage.setItem("janus_role", "admin");
  });
  const entry = baseCase();
  entry.approval_count = 1;
  entry.approval_required = 2;
  entry.approvals = [{ approver: "admin-b", decision: "approve", note: "first vote", created_at: "2027-01-12T09:05:00Z" }];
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
    if (path === "/api/cases/sla-policies") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/cases/approval-policy") {
      return route.fulfill({ status: 200, json: { required_approvals: 2, configured: true, updated_by: "root", updated_at: "2027-01-12T08:00:00Z" } });
    }
    if (path === "/api/cases" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [entry] });
    }
    if (path === "/api/cases/case-chain/approval" && method === "POST") {
      const body = request.postDataJSON() as { decision: string; note?: string };
      captured.approval = body;
      const votes = entry.approvals || [];
      if (votes.length >= 2) return route.fulfill({ status: 409, json: { error: "case must be pending_approval" } });
      votes.push({ approver: "admin-c", decision: body.decision, note: body.note || "", created_at: "2027-01-12T10:00:00Z" });
      entry.approvals = votes;
      entry.approval_count = votes.length;
      entry.status = "resolved";
      entry.approval_decision = "approved";
      entry.approval_by = "admin-c";
      entry.approval_at = "2027-01-12T10:00:00Z";
      entry.approval_note = body.note || "";
      return route.fulfill({ status: 200, json: entry });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());
  await expect(page.getByTestId("case-approval-policy-panel")).toContainText("configured");
  await expect(page.getByLabel("Required case approvals")).toHaveValue("2");
  await expect(page.getByTestId("case-approval-progress-case-chain")).toHaveText("Approvals 1 of 2");
  await expect(page.getByTestId("case-case-chain")).toContainText("admin-b: approve (first vote)");
  await expect(page.getByRole("button", { name: "Approve case Chain approval" })).toBeVisible();

  await page.getByLabel("Approval note for Chain approval").fill("second vote");
  await page.getByRole("button", { name: "Approve case Chain approval" }).click();
  await expect(page.getByText('Case "Chain approval" approved.')).toBeVisible();
  expect(captured.approval).toEqual({ decision: "approve", note: "second vote" });
  await expect(page.getByLabel("Case status for Chain approval")).toHaveValue("resolved");
  await expect(page.getByTestId("case-case-chain")).toContainText("Approved by admin-c — second vote");
  await expect(page.getByTestId("case-case-chain")).toContainText("admin-c: approve (second vote)");
});

test("Viewer sees approval-chain policy read-only", async ({ page }) => {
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
    if (path === "/api/cases") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/cases/sla-policies") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/cases/approval-policy") {
      return route.fulfill({ status: 200, json: { required_approvals: 3, configured: true, updated_by: "root" } });
    }
    return route.fulfill({ status: 200, json: [] });
  });
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());
  const panel = page.getByTestId("case-approval-policy-panel");
  await expect(panel).toContainText("Required approvals: 3");
  await expect(panel).toContainText("configured");
  await expect(page.getByLabel("Required case approvals")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Save approval policy" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Reset approval policy" })).toHaveCount(0);
});
