import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

function commonRoutes(path: string, method: string) {
  if (path === "/api/health") {
    return { status: 200, json: { status: "ok", api_version: "1", db: "connected" } };
  }
  if (path === "/api/overview") {
    return {
      status: 200,
      json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} },
    };
  }
  if (path === "/api/policies") return { status: 200, json: { active: "", available: [] } };
  if (path === "/api/assets") return { status: 200, headers: { "X-Total-Count": "0" }, json: [] };
  if (path === "/api/tenant/update-policy") {
    return { status: 200, json: { tenant_id: "default", channel: "stable", rollout_percent: 100, paused: false } };
  }
  if (path === "/api/fleet/config") {
    return { status: 200, json: { exclude_dirs: "", min_key_size: 2048, scan_schedule: "daily" } };
  }
  if (path === "/api/retention") return { status: 200, json: { retention_days: 90, auto_purge: true } };
  if (method === "GET") return { status: 200, json: [] };
  return { status: 200, json: {} };
}

test("Tenant settings toggles the ITSM change ticket requirement", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-change");
    localStorage.setItem("janus_role", "admin");
  });
  let saved: Record<string, unknown> | null = null;
  let settings: Record<string, unknown> = {
    tenant_id: "default", display_name: "SOC", primary_color: "#11845b",
    support_email: "", support_url: "", max_api_tokens: 0, max_local_users: 0,
    legal_hold: false, legal_hold_reason: "", data_region: "us-east-1",
    consent_llm_processing: true, consent_binary_analysis: true, consent_memory_scraping: true,
    enforce_maintenance_windows: false, require_change_ticket: false, updated_by: "admin",
  };
  await page.route("**/api/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === "/api/tenant/settings" && request.method() === "GET") {
      return route.fulfill({ status: 200, json: settings });
    }
    if (path === "/api/tenant/settings" && request.method() === "PUT") {
      saved = request.postDataJSON() as Record<string, unknown>;
      settings = { ...settings, ...(saved as Record<string, unknown>) };
      return route.fulfill({ status: 200, json: settings });
    }
    return route.fulfill(commonRoutes(path, request.method()));
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.evaluate(() => document.getElementById("tab-fleet")?.click());
  await expect(page.getByRole("heading", { name: "Tenant Settings" })).toBeVisible();
  const checkbox = page.getByLabel("Require ITSM change ticket");
  await expect(checkbox).not.toBeChecked();
  await checkbox.check();
  await page.getByRole("button", { name: "Save tenant settings" }).click();
  await expect(page.getByText("Tenant settings saved")).toBeVisible();
  expect(saved).toMatchObject({ require_change_ticket: true });
  await expect(checkbox).toBeChecked();
});

test("Migration console links change tickets on enqueue, history and approvals", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-change");
    localStorage.setItem("janus_role", "admin");
  });
  const enqueueBodies: Array<Record<string, unknown>> = [];
  const migration = {
    command_id: "cmd-ticket-101", host_uuid: "host-1", target_service: "nginx",
    migration_profile: "pqc", target_kem: "ML-KEM-768", target_signature: "ML-DSA-65",
    config_path: "/etc/nginx/nginx.conf", state: 3, dry_run: false,
    issued_at: "2027-01-10T08:00:00Z", updated_at: "2027-01-10T08:05:00Z",
    last_error: "", output: "", change_ticket: "CHG-0007",
  };
  const approval = {
    command_id: "cmd-ticket-303", host_uuid: "host-1", target_service: "nginx",
    config_path: "/etc/nginx/nginx.conf", dry_run: false, delivery_status: "pending_approval",
    approval_status: "pending", approval_required: 2, approval_count: 0, requester: "maker",
    change_ticket: "CHG-0101", issued_at: "2027-01-10T09:00:00Z", approvals: [],
  };
  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    const method = request.method();
    if (path === "/api/migrations" && method === "GET") {
      return route.fulfill({ status: 200, json: [migration] });
    }
    if (path === "/api/migrations/enqueue" && method === "POST") {
      enqueueBodies.push(request.postDataJSON() as Record<string, unknown>);
      return route.fulfill({ status: 200, json: { command_id: "cmd-ticket-202", status: "queued" } });
    }
    if (path === "/api/migrations/approval-policy" && method === "GET") {
      return route.fulfill({ status: 200, json: { required_approvals: 2, configured: true, updated_by: "admin" } });
    }
    if (path === "/api/migrations/approvals" && method === "GET") {
      return route.fulfill({ status: 200, json: [approval] });
    }
    return route.fulfill(commonRoutes(path, method));
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-migrations") !== null);
  await page.evaluate(() => document.getElementById("tab-migrations")?.click());
  await expect(page.getByRole("heading", { name: "Migration Control Console" })).toBeVisible();

  // Entering a ticket on the console sends change_ticket with the enqueue request.
  await page.getByLabel("Change ticket").fill("CHG-9001");
  await page.locator('[data-action="enqueue"]').click();
  await expect(page.getByTestId("toast")).toContainText("Queued cmd-ticket-202");
  expect(enqueueBodies).toHaveLength(1);
  expect(enqueueBodies[0]).toMatchObject({ dry_run: true, change_ticket: "CHG-9001" });

  // Migration history shows the linked change ticket in row details.
  const row = page.getByTestId("migration-row-cmd-ticket-101");
  await expect(row).toBeVisible();
  await row.click();
  await expect(page.getByTestId("migration-change-ticket-cmd-ticket-101")).toContainText("Change ticket: CHG-0007");

  // Approval queue surfaces the change ticket for approvers.
  const panel = page.getByTestId("migration-approvals-panel");
  await expect(panel).toBeVisible();
  await expect(page.getByTestId("approval-change-ticket-cmd-ticket-303")).toContainText("Change ticket: CHG-0101");

  const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const serious = axe.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(
    serious,
    `migration change ticket accessibility violations:\n` +
      serious.map(v => `${v.id} (${v.impact}): ${v.nodes.slice(0, 5).map(n => n.target.join(" ")).join(" ; ")}`).join("\n"),
  ).toEqual([]);
});
