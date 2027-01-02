import { expect, test } from "@playwright/test";

test("fleet health surfaces alerts, quarantine toggling and redacted diagnostic bundles", async ({ page }) => {
  const quarantined = new Set<string>();
  const quarantineBodies: Array<Record<string, unknown>> = [];
  const bundleRequests: string[] = [];

  await page.route("**/api/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({
        status: 200,
        json: { assets: 2, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} },
      });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") {
      return route.fulfill({
        status: 200,
        headers: { "X-Total-Count": "2" },
        json: [
          {
            host_uuid: "agent-good", hostname: "good-agent", os_name: "Linux", os_version: "24.04",
            arch: "x86_64", execution_mode: 1, last_seen: "2026-06-11T00:00:00Z", scan_progress: 0,
            current_scan_path: "", cpu_usage: 0, mem_usage: 0, status: "Idle", total_files_scanned: 0,
          },
          {
            host_uuid: "agent-bad", hostname: "bad-agent", os_name: "Windows", os_version: "2022",
            arch: "x86_64", execution_mode: 1, last_seen: "2026-06-10T00:00:00Z", scan_progress: 0,
            current_scan_path: "", cpu_usage: 0, mem_usage: 0, status: "offline", total_files_scanned: 0,
          },
        ],
      });
    }
    if (path === "/api/fleet/health" && request.method() === "GET") {
      const badQuarantined = quarantined.has("agent-bad");
      const badAlerts = [
        { rule: "agent_stalled", severity: "high", message: "agent last seen outside the stall window" },
        { rule: "agent_version_drift", severity: "medium", message: 'agent version "0.14.0" differs from recommended 0.15.0' },
        ...(badQuarantined
          ? [{ rule: "agent_quarantined", severity: "medium", message: "agent is quarantined; command delivery is paused: suspicious scan output" }]
          : []),
      ];
      const agents = [
        {
          host_uuid: "agent-good", hostname: "good-agent", os_name: "Linux", agent_version: "0.15.0",
          last_seen: "2026-06-11T00:00:00Z", stalled: false, quarantined: false, healthy: true, alerts: [],
        },
        {
          host_uuid: "agent-bad", hostname: "bad-agent", os_name: "Windows", agent_version: "0.14.0",
          last_seen: "2026-06-10T00:00:00Z", stalled: true, quarantined: badQuarantined,
          ...(badQuarantined ? { quarantine_reason: "suspicious scan output" } : {}),
          healthy: false, alerts: badAlerts,
        },
      ];
      return route.fulfill({
        status: 200,
        json: {
          generated_at: "2026-06-11T00:00:00Z", tenant_id: "default", recommended_version: "0.15.0",
          summary: {
            total: 2, healthy: 1, stalled: 1, quarantined: badQuarantined ? 1 : 0,
            version_drift: 1, command_failures: 0, alerts: badAlerts.length,
          },
          agents,
        },
      });
    }
    if (path === "/api/agents/agent-bad/quarantine" && request.method() === "POST") {
      quarantineBodies.push((request.postDataJSON() || {}) as Record<string, unknown>);
      quarantined.add("agent-bad");
      return route.fulfill({ status: 200, json: { host_uuid: "agent-bad", quarantined: true } });
    }
    if (path === "/api/agents/agent-bad/quarantine/release" && request.method() === "POST") {
      quarantined.delete("agent-bad");
      return route.fulfill({ status: 200, json: { host_uuid: "agent-bad", quarantined: false } });
    }
    if (path === "/api/agents/agent-bad/diagnostics/bundle" && request.method() === "GET") {
      bundleRequests.push("agent-bad");
      return route.fulfill({
        status: 200,
        json: { host_uuid: "agent-bad", diagnostics: "<redacted>", diagnostics_redactions: 3 },
      });
    }
    if (path === "/api/fleet/config") {
      return route.fulfill({ status: 200, json: { exclude_dirs: "", min_key_size: 2048, scan_schedule: "daily" } });
    }
    if (path === "/api/retention") return route.fulfill({ status: 200, json: { retention_days: 90, auto_purge: true } });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.evaluate(() => document.getElementById("tab-fleet")?.click());

  const panel = page.getByTestId("fleet-health-panel");
  await expect(panel.getByRole("heading", { name: "Fleet Health, Alerts & Quarantine" })).toBeVisible();
  const summary = panel.getByTestId("fleet-health-summary");
  await expect(summary).toContainText("Agents: 2");
  await expect(summary).toContainText("Healthy: 1");
  await expect(summary).toContainText("Stalled: 1");
  await expect(summary).toContainText("Alerts: 2");
  await expect(summary).toContainText("Quarantined: 0");

  const alerts = panel.getByRole("list", { name: "Fleet health alerts" });
  await expect(alerts).toContainText("agent_stalled [high]: agent last seen outside the stall window");
  await expect(alerts).toContainText("agent_version_drift [medium]");
  await expect(alerts).toContainText("good-agent");
  await expect(alerts).not.toContainText("agent_quarantined");

  await panel.getByLabel("Quarantine reason").fill("suspicious scan output");
  await panel.getByRole("button", { name: "Quarantine bad-agent" }).click();
  await expect(panel.getByRole("status")).toContainText("Agent bad-agent quarantined; command delivery paused.");
  expect(quarantineBodies).toEqual([{ reason: "suspicious scan output" }]);
  await expect(summary).toContainText("Alerts: 3");
  await expect(summary).toContainText("Quarantined: 1");
  await expect(alerts).toContainText("agent_quarantined [medium]");
  await expect(alerts).toContainText("Quarantine reason: suspicious scan output");
  await expect(panel.getByRole("button", { name: "Release quarantine for bad-agent" })).toBeVisible();

  await panel.getByRole("button", { name: "Release quarantine for bad-agent" }).click();
  await expect(panel.getByRole("status")).toContainText("Quarantine released for bad-agent.");
  await expect(summary).toContainText("Alerts: 2");
  await expect(summary).toContainText("Quarantined: 0");
  await expect(panel.getByRole("button", { name: "Quarantine bad-agent" })).toBeVisible();

  await panel.getByRole("button", { name: "Download diagnostic bundle for bad-agent" }).click();
  await expect(panel.getByRole("status")).toContainText("Diagnostic bundle for bad-agent: 3 redaction(s).");
  expect(bundleRequests).toEqual(["agent-bad"]);
});
