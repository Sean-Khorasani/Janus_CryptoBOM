import { expect, test } from "@playwright/test";

test("Analytics shows posture trends, snapshot capture and scan diff", async ({ page }) => {
  let snapshotCalls = 0;
  let diffHostQuery = "";
  let remediationDaysQuery = "";
  const remediation = {
    tenant_id: "default",
    days: 30,
    since: "2026-12-03T00:00:00Z",
    until: "2027-01-02T00:00:00Z",
    daily: [
      { date: "2027-01-01", created: 2, resolved: 1, reopened: 0, resolved_on_time: 1, resolved_late: 0, open: 5, net_change: 1 },
      { date: "2027-01-02", created: 0, resolved: 1, reopened: 1, resolved_on_time: 0, resolved_late: 1, open: 5, net_change: 0 },
    ],
    totals: {
      created: 2, resolved: 2, reopened: 1, resolved_on_time: 1, resolved_late: 1, open: 5, closed: 4,
      open_at_window_start: 5, net_change: 0, velocity_per_day: 0.0666666667, mean_time_to_remediate_hours: 14.5, window_days: 30,
    },
    sla: {
      assigned_total: 4, open_overdue: 1, closed_late: 1, closed_on_time: 1, breached_total: 2, on_track_total: 2,
      breach_rate_pct: 50, due_next_7_days: 1, due_next_30_days: 2,
    },
  };
  const points = [
    {
      snapshot_id: 1, captured_at: "2027-01-01T00:00:00Z", assets: 4, components: 10, findings: 7,
      critical_findings: 1, high_findings: 2, medium_findings: 3, low_findings: 1,
      open_migrations: 1, stalled_agents: 0, readiness_score: 72,
    },
    {
      snapshot_id: 2, captured_at: "2027-01-01T12:00:00Z", assets: 4, components: 10, findings: 10,
      critical_findings: 2, high_findings: 3, medium_findings: 4, low_findings: 1,
      open_migrations: 1, stalled_agents: 1, readiness_score: 66,
    },
    {
      snapshot_id: 3, captured_at: "2027-01-02T00:00:00Z", assets: 4, components: 11, findings: 12,
      critical_findings: 3, high_findings: 3, medium_findings: 5, low_findings: 1,
      open_migrations: 2, stalled_agents: 1, readiness_score: 64,
    },
  ];
  const deltas = {
    assets: 0, components: 1, findings: 5, critical_findings: 2, high_findings: 1,
    medium_findings: 2, low_findings: 0, open_migrations: 1, stalled_agents: 1, readiness_score: -8,
  };
  const scanDiff = {
    host_uuid: "asset-1",
    hostname: "edge-nyc",
    from_scan: { scan_id: "scan-old", scan_started: "2027-01-01T00:00:00Z", scan_finished: "2027-01-01T00:01:00Z", finding_count: 4, component_count: 3 },
    to_scan: { scan_id: "scan-new", scan_started: "2027-01-02T00:00:00Z", scan_finished: "2027-01-02T00:01:00Z", finding_count: 5, component_count: 3 },
    components: {
      new: [{ bom_ref: "b-new", name: "boringssl", version: "1.1.1" }],
      removed: [{ bom_ref: "b-removed", name: "oldcrypto", version: "0.9" }],
      changed: [{
        key: "comp-openssl",
        name: "openssl",
        from: { bom_ref: "comp-openssl-1", name: "openssl", version: "1.1.1" },
        to: { bom_ref: "comp-openssl-2", name: "openssl", version: "3.5.0" },
      }],
      unchanged: 4,
    },
    findings: {
      new: [{ finding_id: "f-new", severity: 4, title: "New RSA finding", description: "", asset_ref: "a", algorithm: "RSA", policy_rule_id: "JANUS-1", confidence: 0.9 }],
      resolved: [{ finding_id: "f-old", severity: 2, title: "Resolved ECDSA finding", description: "", asset_ref: "a", algorithm: "ECDSA", policy_rule_id: "JANUS-2", confidence: 0.8 }],
      regressed: [{
        key: "finding-reg",
        from: { finding_id: "f-reg", severity: 3, title: "Regressed TLS finding", description: "", asset_ref: "a", algorithm: "TLS", policy_rule_id: "JANUS-3", confidence: 0.9 },
        to: { finding_id: "f-reg", severity: 4, title: "Regressed TLS finding", description: "", asset_ref: "a", algorithm: "TLS", policy_rule_id: "JANUS-3", confidence: 0.95 },
      }],
      persisting: 2,
    },
  };

  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 1, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") {
      return route.fulfill({
        status: 200,
        headers: { "X-Total-Count": "1" },
        json: [{
          host_uuid: "asset-1", hostname: "edge-nyc", os_name: "Linux", os_version: "6", arch: "x86_64",
          execution_mode: 1, last_seen: "2027-01-02T00:00:00Z", scan_progress: 100, current_scan_path: "/",
          cpu_usage: 1, mem_usage: 2, status: "Idle", total_files_scanned: 10, agent_version: "1.0",
          observed_ip: "10.0.0.5", dns_name: "edge-nyc", first_registered_at: "2027-01-01T00:00:00Z",
          last_registered_at: "2027-01-02T00:00:00Z", last_scan_id: "scan-new",
        }],
      });
    }
    if (path === "/api/analytics/trends") {
      return route.fulfill({
        status: 200,
        json: { tenant_id: "default", days: 30, points, deltas },
      });
    }
    if (path === "/api/analytics/snapshot" && request.method() === "POST") {
      snapshotCalls += 1;
      const created = {
        snapshot_id: 4, captured_at: "2027-01-02T06:00:00Z", assets: 4, components: 11, findings: 12,
        critical_findings: 2, high_findings: 3, medium_findings: 5, low_findings: 2,
        open_migrations: 2, stalled_agents: 1, readiness_score: 75,
      };
      points.push(created);
      return route.fulfill({ status: 201, json: created });
    }
    if (path === "/api/analytics/remediation") {
      remediationDaysQuery = url.searchParams.get("days") || "";
      return route.fulfill({ status: 200, json: remediation });
    }
    if (path === "/api/analytics/scan-diff") {
      diffHostQuery = url.searchParams.get("host_uuid") || "";
      return route.fulfill({ status: 200, json: scanDiff });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-analytics") !== null);
  await page.evaluate(() => document.getElementById("tab-analytics")?.click());

  await expect(page.getByRole("heading", { name: "Analytics & Reporting" })).toBeVisible();
  await expect(page.getByRole("img", { name: "Readiness score trend over 3 snapshots" })).toBeVisible();
  await expect(page.getByText("Latest readiness").locator("..")).toContainText("64");
  await expect(page.getByText("Readiness change").locator("..")).toContainText("-8");
  await expect(page.getByText("Findings change").locator("..")).toContainText("+5");
  await expect(page.getByText("Critical change").locator("..")).toContainText("+2");
  await expect(page.getByRole("table", { name: "Posture snapshots" })).toContainText("72");

  await expect(page.getByRole("heading", { name: "Remediation burn-down, velocity & SLA" })).toBeVisible();
  await expect(page.getByRole("img", { name: "Open findings burn-down over 30 days" })).toBeVisible();
  await expect(page.getByText("0.07 per day")).toBeVisible();
  await expect(page.getByText("Mean time to remediate", { exact: true }).locator("..")).toContainText("14.5h");
  await expect(page.getByText("SLA breaches", { exact: true }).locator("..")).toContainText("2 / 4");
  await expect(page.getByText("SLA breaches", { exact: true }).locator("..")).toContainText("50.0% breach rate");
  await expect(page.getByText(/SLA: 1 open overdue, 1 closed late, 1 closed on time; 1 due in the next 7 days and 2 in the next 30 days/)).toBeVisible();
  await expect(page.getByRole("table", { name: "Remediation daily activity" })).toContainText("2027-01-02");
  expect(remediationDaysQuery).toBe("30");
  await page.getByLabel("Trend window days").selectOption("7");
  await expect.poll(() => remediationDaysQuery).toBe("7");

  await page.getByRole("button", { name: "Capture snapshot" }).click();
  await expect.poll(() => snapshotCalls).toBe(1);
  await expect(page.getByText("Snapshot captured: readiness 75, findings 12")).toBeVisible();
  await expect(page.getByRole("img", { name: "Readiness score trend over 4 snapshots" })).toBeVisible();

  await page.getByLabel("Host for scan diff").selectOption("asset-1");
  await page.getByRole("button", { name: "Load scan diff" }).click();
  await expect.poll(() => diffHostQuery).toBe("asset-1");
  await expect(page.getByText("edge-nyc: scan")).toContainText("scan-old");
  await expect(page.getByText("edge-nyc: scan")).toContainText("scan-new");
  await expect(page.getByText(/1 new, 1 removed, 1 changed, 4 unchanged/)).toBeVisible();
  await expect(page.getByText(/1 new, 1 resolved, 1 regressed, 2 persisting/)).toBeVisible();
  await expect(page.getByText("New RSA finding")).toBeVisible();
  await expect(page.getByText("Resolved ECDSA finding")).toBeVisible();
  await expect(page.getByText("Regressed TLS finding")).toBeVisible();
  await expect(page.getByText("openssl 1.1.1 to 3.5.0")).toBeVisible();
});
