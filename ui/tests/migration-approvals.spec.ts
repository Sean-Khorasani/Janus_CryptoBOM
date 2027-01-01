import { expect, test } from "@playwright/test";

test("Fleet migration approvals panel configures m-of-n policy and records admin votes", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-voter");
    localStorage.setItem("janus_role", "admin");
  });
  let policy = { required_approvals: 0, configured: false };
  const items: Array<Record<string, unknown>> = [
    {
      command_id: "cmd-alpha-123456", host_uuid: "host-a1", target_service: "nginx", config_path: "/etc/nginx.conf",
      dry_run: false, delivery_status: "pending_approval", approval_status: "pending", approval_required: 2,
      approval_count: 0, requester: "requester-b", issued_at: "2027-01-12T08:00:00Z", approvals: [],
    },
    {
      command_id: "cmd-self-1234567", host_uuid: "host-a1", target_service: "sshd", config_path: "/etc/ssh/sshd_config",
      dry_run: false, delivery_status: "pending_approval", approval_status: "pending", approval_required: 2,
      approval_count: 0, requester: "admin-voter", issued_at: "2027-01-12T08:05:00Z", approvals: [],
    },
    {
      command_id: "cmd-beta-123456", host_uuid: "host-a2", target_service: "nginx", config_path: "/etc/nginx.conf",
      dry_run: false, delivery_status: "pending_approval", approval_status: "pending", approval_required: 2,
      approval_count: 0, requester: "requester-c", issued_at: "2027-01-12T08:10:00Z", approvals: [],
    },
  ];
  const captured: Record<string, unknown> = { votes: [] as Array<Record<string, unknown>> };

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
    if (path === "/api/migrations") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/migrations/approval-policy") {
      if (method === "GET") return route.fulfill({ status: 200, json: policy });
      if (method === "PUT") {
        const body = request.postDataJSON() as { required_approvals: number };
        captured.policyPut = body;
        policy = { required_approvals: body.required_approvals, configured: true };
        return route.fulfill({ status: 200, json: { ...policy, updated_by: "admin-voter" } });
      }
      if (method === "DELETE") {
        captured.policyDelete = true;
        policy = { required_approvals: 0, configured: false };
        return route.fulfill({ status: 200, json: { deleted: true } });
      }
    }
    if (path === "/api/migrations/approvals" && method === "GET") {
      const status = url.searchParams.get("status") || "pending";
      const filtered = items.filter(i => status === "all" || i.approval_status === status);
      return route.fulfill({ status: 200, json: filtered });
    }
    if (path.startsWith("/api/migrations/approvals/") && method === "POST") {
      const commandId = decodeURIComponent(path.slice("/api/migrations/approvals/".length));
      const body = request.postDataJSON() as { decision: string; note?: string };
      (captured.votes as Array<Record<string, unknown>>).push({ commandId, ...body });
      const entry = items.find(i => i.command_id === commandId);
      if (!entry) return route.fulfill({ status: 404, json: { error: "command not found" } });
      const votes = (entry.approvals as Array<Record<string, unknown>>) || [];
      votes.push({ approver: "admin-voter", decision: body.decision, note: body.note || "", created_at: "2027-01-12T09:00:00Z" });
      entry.approvals = votes;
      entry.approval_count = votes.length;
      if (body.decision === "reject") {
        entry.approval_status = "rejected";
        entry.delivery_status = "rejected";
      } else if (votes.length >= Number(entry.approval_required)) {
        entry.approval_status = "approved";
        entry.delivery_status = "queued";
      }
      return route.fulfill({ status: 200, json: entry });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-migrations") !== null);
  await page.evaluate(() => document.getElementById("tab-migrations")?.click());
  const panel = page.getByTestId("migration-approvals-panel");
  await expect(panel).toBeVisible();
  await expect(panel).toContainText("Approval policy off");

  await page.getByLabel("Required migration approvals").fill("2");
  await page.getByRole("button", { name: "Save policy", exact: true }).click();
  await expect(page.getByText("Migration approval policy saved.")).toBeVisible();
  expect(captured.policyPut).toEqual({ required_approvals: 2 });
  await expect(panel).toContainText("Active: 2 approvals required");
  await expect(panel.getByRole("button", { name: "Remove policy" })).toBeVisible();

  // Requester sees own-command separation notice.
  await expect(page.getByTestId("approval-command-cmd-self-1234567")).toContainText("Own command (another admin must decide)");
  await expect(page.getByRole("button", { name: "Approve command cmd-self-1234567" })).toHaveCount(0);

  // First distinct approval records 1/2 and replaces buttons with your-vote notice.
  await page.getByLabel("Approval note for cmd-alpha-123456").fill("reviewed diff");
  await page.getByRole("button", { name: "Approve command cmd-alpha-123456" }).click();
  await expect(page.getByText("Approval recorded (1 of 2).")).toBeVisible();
  expect((captured.votes as Array<Record<string, unknown>>)[0]).toEqual({ commandId: "cmd-alpha-123456", decision: "approve", note: "reviewed diff" });
  await expect(page.getByTestId("approval-command-cmd-alpha-123456")).toContainText("1 / 2 (pending)");
  await expect(page.getByTestId("approval-command-cmd-alpha-123456")).toContainText("Your vote recorded");

  // Reject another command immediately moves it out of pending list.
  await page.getByLabel("Approval note for cmd-beta-123456").fill("too risky");
  await page.getByRole("button", { name: "Reject command cmd-beta-123456" }).click();
  await expect(page.getByText("Command rejected (rejected).")).toBeVisible();
  await expect(page.getByTestId("approval-command-cmd-beta-123456")).toHaveCount(0);
  await page.getByLabel("Filter migration approvals").selectOption("rejected");
  await expect(page.getByTestId("approval-command-cmd-beta-123456")).toContainText("rejected");

  await page.getByRole("button", { name: "Remove policy" }).click();
  await expect(page.getByText("Migration approval policy removed; new active migrations are not held.")).toBeVisible();
  expect(captured.policyDelete).toBe(true);
  await expect(panel).toContainText("Approval policy off");
});

test("Non-admin roles see migration approvals read-only", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "operator-a");
    localStorage.setItem("janus_role", "operator");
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
    if (path === "/api/migrations") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/migrations/approval-policy") {
      return route.fulfill({ status: 200, json: { required_approvals: 3, configured: true, updated_by: "root" } });
    }
    if (path === "/api/migrations/approvals") {
      return route.fulfill({
        status: 200,
        json: [{
          command_id: "cmd-ro-1", host_uuid: "h1", target_service: "nginx", config_path: "/etc/nginx.conf",
          dry_run: false, delivery_status: "pending_approval", approval_status: "pending", approval_required: 3,
          approval_count: 1, requester: "maker", issued_at: "2027-01-12T08:00:00Z", approvals: [],
        }],
      });
    }
    return route.fulfill({ status: 200, json: [] });
  });
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-migrations") !== null);
  await page.evaluate(() => document.getElementById("tab-migrations")?.click());
  const panel = page.getByTestId("migration-approvals-panel");
  await expect(panel).toContainText("Active: 3 approvals required");
  await expect(panel).toContainText("1 / 3 (pending)");
  await expect(panel).toContainText("Admin role is required to configure or vote on migration approvals.");
  await expect(page.getByLabel("Required migration approvals")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Approve command cmd-ro-1" })).toHaveCount(0);
});
