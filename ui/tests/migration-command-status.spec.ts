import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

function baseRoutes(path: string, method: string) {
  if (path === "/api/health") return { status: 200, json: { status: "ok", api_version: "1", db: "connected" } };
  if (path === "/api/overview") {
    return {
      status: 200,
      json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} },
    };
  }
  if (path === "/api/policies") return { status: 200, json: { active: "", available: [] } };
  if (path === "/api/assets") return { status: 200, headers: { "X-Total-Count": "0" }, json: [] };
  if (path === "/api/waves") return { status: 200, json: { plans: [], checklist: [] } };
  if (path === "/api/migrations/approval-policy") return { status: 200, json: { required_approvals: 0, configured: false } };
  if (path === "/api/migrations/approvals") return { status: 200, json: [] };
  if (path === "/api/migrations" && method === "GET") return { status: 200, json: [] };
  if (method === "GET") return { status: 200, json: [] };
  return { status: 200, json: {} };
}

const initialStatus = {
  tenant_id: "default",
  generated_at: "2027-06-01T12:00:00Z",
  stalled_after_seconds: 900,
  total: 8,
  active: 7,
  dry_run: 1,
  in_flight: 2,
  stalled: 1,
  failed: 1,
  succeeded: 1,
  pending_approval: 1,
  state_counts: { pending: 2, locked: 0, applying: 1, validating: 1, rolling_back: 0, succeeded: 1, failed: 1, unspecified: 0 },
  delivery_counts: { queued: 1, pending_approval: 1, delivering: 2, delivered: 2, rejected: 0, other: 0 },
  approval_counts: { not_required: 5, pending: 1, approved: 0, rejected: 0, other: 0 },
  in_flight_commands: [
    {
      command_id: "cmd-stalled", host_uuid: "h1", hostname: "web-1", target_service: "nginx",
      config_path: "/etc/nginx.conf", migration_profile: "pqc", state: 3, state_name: "applying",
      delivery_status: "delivering", approval_status: "", approval_required: 0, requested_by: "op-a",
      change_ticket: "CHG-A", stalled: true, age_seconds: 7200, state_age_seconds: 1800,
      issued_at: "2027-06-01T10:00:00Z", updated_at: "2027-06-01T11:30:00Z",
    },
    {
      command_id: "cmd-approval", host_uuid: "h2", hostname: "web-2", target_service: "sshd",
      config_path: "/etc/ssh/sshd_config", state: 1, state_name: "pending", delivery_status: "pending_approval",
      approval_status: "pending", approval_required: 2, requested_by: "op-b", change_ticket: "CHG-P",
      stalled: false, age_seconds: 600, state_age_seconds: 300,
      issued_at: "2027-06-01T11:50:00Z", updated_at: "2027-06-01T11:55:00Z",
    },
  ],
  recent_failures: [
    {
      command_id: "cmd-failed", host_uuid: "h1", hostname: "web-1", target_service: "nginx",
      config_path: "/etc/nginx.conf", state: 7, state_name: "failed", delivery_status: "delivered",
      approval_status: "", approval_required: 0, change_ticket: "CHG-F", stalled: false,
      age_seconds: 3600, state_age_seconds: 60, issued_at: "2027-06-01T11:00:00Z",
      updated_at: "2027-06-01T11:59:00Z", last_error: "reload failed",
    },
  ],
};

const refreshedStatus = {
  ...initialStatus,
  generated_at: "2027-06-01T12:05:00Z",
  total: 9, active: 8, in_flight: 1, stalled: 0, failed: 0, succeeded: 2, pending_approval: 0,
  state_counts: { pending: 0, locked: 0, applying: 0, validating: 1, rolling_back: 0, succeeded: 7, failed: 0, unspecified: 0 },
  delivery_counts: { queued: 0, pending_approval: 0, delivering: 1, delivered: 7, rejected: 0, other: 0 },
  approval_counts: { not_required: 8, pending: 0, approved: 0, rejected: 0, other: 0 },
  in_flight_commands: [
    {
      command_id: "cmd-validating", host_uuid: "h2", hostname: "web-2", target_service: "apache",
      config_path: "/etc/apache2/apache2.conf", state: 4, state_name: "validating",
      delivery_status: "delivering", approval_status: "", approval_required: 0, requested_by: "op-c",
      change_ticket: "CHG-V", stalled: false, age_seconds: 300, state_age_seconds: 120,
      issued_at: "2027-06-01T12:00:00Z", updated_at: "2027-06-01T12:03:00Z",
    },
  ],
  recent_failures: [],
};

test("Migration command status dashboard renders counts, in-flight/stalled commands and recent failures", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-status");
    localStorage.setItem("janus_role", "admin");
  });
  let statusCalls = 0;
  let mode: "initial" | "refreshed" | "error" = "initial";
  await page.route("**/api/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const method = request.method();
    if (path === "/api/migrations/status" && method === "GET") {
      statusCalls += 1;
      if (mode === "error") return route.fulfill({ status: 500, json: { error: "status unavailable" } });
      return route.fulfill({ status: 200, json: mode === "initial" ? initialStatus : refreshedStatus });
    }
    const base = baseRoutes(path, method);
    return route.fulfill(base);
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-migrations") !== null);
  await page.evaluate(() => document.getElementById("tab-migrations")?.click());
  const panel = page.getByTestId("command-status-panel");
  await expect(panel).toBeVisible();
  await expect(panel.getByRole("heading", { name: "Migration Command Status" })).toBeVisible();

  await expect(panel.getByTestId("command-status-active")).toHaveText("7");
  await expect(panel.getByTestId("command-status-in-flight")).toHaveText("2");
  await expect(panel.getByTestId("command-status-stalled")).toHaveText("1");
  await expect(panel.getByTestId("command-status-pending-approval")).toHaveText("1");
  await expect(panel.getByTestId("command-status-failed")).toHaveText("1");
  await expect(panel.getByTestId("command-status-succeeded")).toHaveText("1");
  await expect(panel.getByTestId("command-status-dry-run")).toHaveText("1");
  await expect(panel.getByTestId("command-status-total")).toHaveText("8");

  await expect(panel.getByTestId("command-status-state-pending")).toContainText("2");
  await expect(panel.getByTestId("command-status-state-applying")).toContainText("1");
  await expect(panel.getByTestId("command-status-delivery-pending_approval")).toContainText("1");
  await expect(panel.getByTestId("command-status-delivery-delivering")).toContainText("2");
  await expect(panel.getByTestId("command-status-approval-pending")).toContainText("1");
  await expect(panel.getByTestId("command-status-approval-not_required")).toContainText("5");

  const stalledRow = panel.getByTestId("command-status-inflight-cmd-stalled");
  await expect(stalledRow).toContainText("web-1");
  await expect(stalledRow).toContainText("applying");
  await expect(stalledRow).toContainText("Stalled");
  await expect(stalledRow).toContainText("2h 0m");
  await expect(stalledRow).toContainText("in state 30m");
  await expect(stalledRow).toContainText("CHG-A");
  await expect(stalledRow).toContainText("op-a");
  const approvalRow = panel.getByTestId("command-status-inflight-cmd-approval");
  await expect(approvalRow).toContainText("On track");
  await expect(approvalRow).toContainText("pending (2 required)");
  await expect(approvalRow).toContainText("CHG-P");
  const failureRow = panel.getByTestId("command-status-failure-cmd-failed");
  await expect(failureRow).toContainText("web-1");
  await expect(failureRow).toContainText("reload failed");
  await expect(failureRow).toContainText("CHG-F");

  const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const serious = axe.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(
    serious,
    `command status accessibility violations:\n` +
      serious.map(v => `${v.id} (${v.impact}): ${v.nodes.slice(0, 5).map(n => n.target.join(" ")).join(" ; ")}`).join("\n"),
  ).toEqual([]);

  // Refresh fetches updated counts and replaces in-flight/failure tables.
  mode = "refreshed";
  const callsBeforeRefresh = statusCalls;
  await panel.getByRole("button", { name: "Refresh command status" }).click();
  await expect(panel.getByTestId("command-status-in-flight")).toHaveText("1");
  await expect(panel.getByTestId("command-status-stalled")).toHaveText("0");
  await expect(panel.getByTestId("command-status-failed")).toHaveText("0");
  await expect(panel.getByTestId("command-status-succeeded")).toHaveText("2");
  await expect(panel.getByTestId("command-status-inflight-cmd-validating")).toContainText("validating");
  await expect(panel.getByTestId("command-status-inflight-cmd-stalled")).toHaveCount(0);
  await expect(panel.getByTestId("command-status-no-failures")).toBeVisible();
  await expect(panel.getByTestId("command-status-state-succeeded")).toContainText("7");
  expect(statusCalls).toBeGreaterThan(callsBeforeRefresh);

  // Error responses surface an alert without crashing the panel.
  mode = "error";
  await panel.getByRole("button", { name: "Refresh command status" }).click();
  await expect(panel.getByRole("alert")).toContainText("status unavailable");
  await expect(panel.getByTestId("command-status-active")).toHaveText("8");
});
