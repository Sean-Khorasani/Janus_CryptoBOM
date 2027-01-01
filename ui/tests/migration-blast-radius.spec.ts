import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

test("Migration blast radius preview shows bulk risk, hosts, dependents and policy gates", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-blast");
    localStorage.setItem("janus_role", "admin");
  });
  const captured: Array<Record<string, unknown>> = [];
  const preview = {
    generated_at: "2027-06-01T12:00:00Z",
    scope: {
      requested_host_uuids: ["h-ghost"],
      requested_wave_plan_ids: ["wave-1"],
      resolved_host_uuids: ["h1", "h2"],
      missing_host_uuids: ["h-ghost"],
      algorithm: "RSA",
      effective_algorithms: ["RSA"],
    },
    risk_score: 62,
    risk_level: "high",
    risk_factors: [
      { code: "critical_findings", weight: 10, detail: "1 open critical finding(s) in scope" },
      { code: "active_blackout", weight: 10, detail: "1 active blackout window(s) block active migrations" },
    ],
    summary: {
      host_count: 2, active_hosts: 2, decommissioned_hosts: 0, critical_assets: 1,
      open_findings: 3, critical_findings: 1, high_findings: 1, medium_findings: 1, low_findings: 0, info_findings: 0,
      open_migrations: 1, failed_migrations: 0, succeeded_migrations: 0,
      selected_waves: 1, dependent_waves: 1, blocked_dependent_waves: 1,
      active_blackout_windows: 1, active_maintenance_windows: 1, algorithms: 2,
    },
    hosts: [
      {
        host_uuid: "h1", hostname: "web-1", criticality: "critical", owner: "alice", business_service: "Payments",
        tags: ["prod"], lifecycle_status: "active", decommissioned: false,
        open_findings: 2, critical_findings: 1, high_findings: 1, open_migrations: 1, wave_plan_ids: ["wave-1"],
      },
      {
        host_uuid: "h2", hostname: "web-2", criticality: "high",
        tags: [], lifecycle_status: "active", decommissioned: false,
        open_findings: 1, critical_findings: 0, high_findings: 0, open_migrations: 0, wave_plan_ids: ["wave-1"],
      },
    ],
    waves: [
      { plan_id: "wave-1", name: "Wave 1 TLS", wave_number: 1, status: "active", asset_ids: ["h1", "h2"], algorithm_targets: ["RSA"] },
    ],
    dependent_waves: [
      { plan_id: "wave-2", name: "Wave 2 Apps", wave_number: 2, status: "planned", depends_on: ["wave-1"], blocked_by: ["wave-1"], blocked: true },
    ],
    findings_by_severity: { critical: 1, high: 1, medium: 1, low: 0, info: 0 },
    algorithms: [
      { algorithm: "RSA-2048", findings: 2, hosts: 1 },
      { algorithm: "RSA-3072", findings: 1, hosts: 1 },
    ],
    open_migrations: [
      {
        command_id: "cmd-1", host_uuid: "h1", target_service: "nginx", config_path: "/etc/nginx/nginx.conf",
        state: 3, state_name: "applying", change_ticket: "CHG-1", updated_at: "2027-06-01T11:55:00Z",
      },
    ],
    warnings: [
      "1 host(s) in scope were not found in this tenant: h-ghost",
      "1 active critical asset(s) in scope",
      'active blackout window "Freeze" blocks active migrations until 2027-06-01T13:00:00Z',
      "tenant approval policy requires 2 distinct admin approval(s) before active commands are delivered",
    ],
    policy: { required_approvals: 2, enforce_maintenance_windows: true, require_change_ticket: true },
  };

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
    if (path === "/api/migrations/approval-policy") return route.fulfill({ status: 200, json: { required_approvals: 2, configured: true, updated_by: "admin" } });
    if (path === "/api/migrations/approvals") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/waves" && method === "GET") {
      return route.fulfill({
        status: 200,
        json: {
          plans: [
            { plan_id: "wave-2", name: "Wave 2 Apps", wave_number: 2, status: "planned", asset_ids: ["h2"], depends_on: ["wave-1"] },
            { plan_id: "wave-1", name: "Wave 1 TLS", wave_number: 1, status: "active", asset_ids: ["h1", "h2"], algorithm_targets: ["RSA"] },
          ],
          checklist: [],
        },
      });
    }
    if (path === "/api/migrations/blast-radius" && method === "POST") {
      captured.push(request.postDataJSON() as Record<string, unknown>);
      return route.fulfill({ status: 200, json: preview });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-migrations") !== null);
  await page.evaluate(() => document.getElementById("tab-migrations")?.click());
  const panel = page.getByTestId("blast-radius-panel");
  await expect(panel).toBeVisible();
  await expect(panel.getByRole("heading", { name: "Migration Blast Radius Preview" })).toBeVisible();

  // Client-side guard when no scope is selected.
  await panel.getByRole("button", { name: "Preview blast radius" }).click();
  await expect(panel.getByRole("alert")).toContainText("Select at least one wave plan or enter at least one host UUID.");
  expect(captured).toHaveLength(0);

  // Select one wave plan, add a missing host UUID and an algorithm filter.
  await panel.getByRole("checkbox", { name: /Wave 1: Wave 1 TLS/ }).check();
  await panel.getByLabel("Blast radius host UUIDs").fill("h-ghost");
  await panel.getByLabel("Blast radius algorithm").fill("RSA");
  await panel.getByRole("button", { name: "Preview blast radius" }).click();

  await expect(panel.getByTestId("blast-radius-result")).toBeVisible();
  expect(captured).toEqual([{ wave_plan_ids: ["wave-1"], host_uuids: ["h-ghost"], algorithm: "RSA" }]);
  await expect(panel.getByTestId("blast-radius-risk")).toHaveText("high risk · 62/100");
  await expect(panel.getByTestId("blast-radius-summary-hosts")).toHaveText("2");
  await expect(panel.getByTestId("blast-radius-summary-critical-assets")).toHaveText("1");
  await expect(panel.getByTestId("blast-radius-summary-findings")).toContainText("3");
  await expect(panel.getByTestId("blast-radius-summary-findings")).toContainText("(1 critical / 1 high)");
  await expect(panel.getByTestId("blast-radius-summary-migrations")).toHaveText("1");
  await expect(panel.getByTestId("blast-radius-summary-dependents")).toContainText("1");
  await expect(panel.getByTestId("blast-radius-summary-dependents")).toContainText("(1 blocked)");
  await expect(panel.getByTestId("blast-radius-summary-blackouts")).toHaveText("1");
  await expect(panel.getByTestId("blast-radius-policy")).toContainText("2 approval(s) required");
  await expect(panel.getByTestId("blast-radius-policy")).toContainText("maintenance windows enforced");
  await expect(panel.getByTestId("blast-radius-policy")).toContainText("change ticket required");
  await expect(panel.getByTestId("blast-radius-warnings")).toContainText("1 host(s) in scope were not found in this tenant: h-ghost");
  await expect(panel.getByTestId("blast-radius-warnings")).toContainText('active blackout window "Freeze" blocks active migrations');

  const hostRow = panel.getByTestId("blast-radius-host-h1");
  await expect(hostRow).toContainText("web-1");
  await expect(hostRow).toContainText("critical");
  await expect(hostRow).toContainText("2 (1 critical / 1 high)");
  await expect(hostRow).toContainText("wave-1");
  const dependentRow = panel.getByTestId("blast-radius-dependent-wave-2");
  await expect(dependentRow).toContainText("Wave 2: Wave 2 Apps");
  await expect(dependentRow).toContainText("planned");
  await expect(dependentRow).toContainText("Yes");
  const migrationRow = panel.getByTestId("blast-radius-migration-cmd-1");
  await expect(migrationRow).toContainText("applying");
  await expect(migrationRow).toContainText("CHG-1");

  const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const serious = axe.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(
    serious,
    `blast radius accessibility violations:\n` +
      serious.map(v => `${v.id} (${v.impact}): ${v.nodes.slice(0, 5).map(n => n.target.join(" ")).join(" ; ")}`).join("\n"),
  ).toEqual([]);
});
