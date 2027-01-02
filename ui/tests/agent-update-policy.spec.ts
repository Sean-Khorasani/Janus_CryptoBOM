import { expect, test } from "@playwright/test";

const agents = [
  {
    host_uuid: "agent-1", hostname: "finance-01", os_name: "Linux", os_version: "24.04",
    arch: "x86_64", execution_mode: 1, last_seen: "2026-06-11T00:00:00Z", scan_progress: 0,
    current_scan_path: "", cpu_usage: 0, mem_usage: 0, status: "Idle", total_files_scanned: 0,
    agent_version: "1.2.3", observed_ip: "10.0.0.7", dns_name: "finance-01.example.test",
    first_registered_at: "2026-01-01T00:00:00Z", last_registered_at: "2026-06-11T00:00:00Z",
    last_scan_id: "", last_scan_severity: 0, open_findings: 0,
  },
  {
    host_uuid: "agent-2", hostname: "finance-02", os_name: "Linux", os_version: "24.04",
    arch: "x86_64", execution_mode: 1, last_seen: "2026-06-11T00:00:00Z", scan_progress: 0,
    current_scan_path: "", cpu_usage: 0, mem_usage: 0, status: "Idle", total_files_scanned: 0,
    agent_version: "1.2.3", observed_ip: "10.0.0.8", dns_name: "finance-02.example.test",
    first_registered_at: "2026-01-01T00:00:00Z", last_registered_at: "2026-06-11T00:00:00Z",
    last_scan_id: "", last_scan_severity: 0, open_findings: 0,
  },
];

test("agent update rollout panel loads, saves and shows version inventory", async ({ page }) => {
  let saved: Record<string, unknown> | null = null;
  let policy = {
    tenant_id: "default", channel: "stable", rollout_percent: 100, paused: false,
    target_group_ids: [] as string[], rollout_rings: [] as Array<Record<string, unknown>>,
    promotion_min_coverage_percent: 0, promotion_max_command_failure_percent: 100, updated_by: "admin",
  };
  await page.route("**/api/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 2, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "2" }, json: agents });
    if (path === "/api/tenant/update-policy" && request.method() === "GET") {
      return route.fulfill({ status: 200, json: policy });
    }
    if (path === "/api/tenant/update-policy" && request.method() === "PUT") {
      saved = request.postDataJSON() as Record<string, unknown>;
      policy = { ...policy, ...(saved as typeof policy), updated_by: "admin" };
      return route.fulfill({ status: 200, json: policy });
    }
    if (path === "/api/fleet/groups") {
      return route.fulfill({
        status: 200,
        json: [{
          group_id: "grp-win", name: "Finance Windows", priority: 10, enabled: true,
          match_tags: [], match_business_services: [], match_criticalities: [], match_os: [], static_host_uuids: [],
        }],
      });
    }
    if (path === "/api/fleet/config") return route.fulfill({ status: 200, json: { exclude_dirs: "", min_key_size: 2048, scan_schedule: "daily" } });
    if (path === "/api/retention") return route.fulfill({ status: 200, json: { retention_days: 90, auto_purge: true } });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.evaluate(() => document.getElementById("tab-fleet")?.click());
  await expect(page.getByRole("heading", { name: "Agent Update Rollout" })).toBeVisible();
  await expect(page.getByRole("list", { name: "Agent version inventory" })).toContainText("1.2.3: 2");
  await expect(page.getByLabel("Update channel")).toHaveValue("stable");
  await expect(page.getByLabel("Rollout percent")).toHaveValue("100");

  await page.getByLabel("Update channel").fill("canary");
  await page.getByLabel("Rollout percent").fill("25");
  await page.getByLabel("Pause agent updates").check();
  await page.getByLabel("Maintenance start (UTC)").fill("22:00");
  await page.getByLabel("Maintenance end (UTC)").fill("02:00");
  await expect(page.getByLabel("Target group Finance Windows")).toBeVisible();
  await page.getByLabel("Target group Finance Windows").check();
  await page.getByLabel("Ring promotion min coverage percent").fill("90");
  await page.getByLabel("Ring promotion max command failure percent").fill("10");

  // Configure ordered staged rings: canary group at 10%, final catch-all at 100%.
  await page.getByRole("button", { name: "Add rollout ring" }).click();
  await page.getByLabel("Ring 1 name").fill("canary");
  await page.getByLabel("Ring 1 percent").fill("10");
  await page.getByLabel("Ring 1 group Finance Windows").check();
  await expect(page.getByTestId("update-ring-1")).toContainText("1 group(s) selected");
  await page.getByRole("button", { name: "Add rollout ring" }).click();
  await page.getByLabel("Ring 2 name").fill("broad");
  await page.getByLabel("Ring 2 percent").fill("100");
  await expect(page.getByTestId("update-ring-2")).toContainText("Catch-all (must be last ring)");

  await page.getByRole("button", { name: "Save update policy" }).click();
  await expect(page.getByText("Update policy saved")).toBeVisible();
  expect(saved).toMatchObject({
    channel: "canary", rollout_percent: 25, paused: true,
    maintenance_start: "22:00", maintenance_end: "02:00",
    target_group_ids: ["grp-win"],
    promotion_min_coverage_percent: 90, promotion_max_command_failure_percent: 10,
    rollout_rings: [
      { name: "canary", target_group_ids: ["grp-win"], rollout_percent: 10 },
      { name: "broad", target_group_ids: [], rollout_percent: 100 },
    ],
  });
  await expect(page.getByLabel("Update channel")).toHaveValue("canary");
  await expect(page.getByLabel("Rollout percent")).toHaveValue("25");
  await expect(page.getByLabel("Pause agent updates")).toBeChecked();
  await expect(page.getByLabel("Target group Finance Windows")).toBeChecked();
  await expect(page.getByLabel("Ring 1 name")).toHaveValue("canary");
  await expect(page.getByLabel("Ring 1 percent")).toHaveValue("10");
  await expect(page.getByLabel("Ring 1 group Finance Windows")).toBeChecked();
  await expect(page.getByLabel("Ring 2 name")).toHaveValue("broad");
  await expect(page.getByLabel("Ring promotion min coverage percent")).toHaveValue("90");
  await expect(page.getByLabel("Ring promotion max command failure percent")).toHaveValue("10");

  // Removing a ring and re-saving persists the reduced ordered ring list.
  await page.getByRole("button", { name: "Remove ring 2" }).click();
  await expect(page.getByTestId("update-ring-2")).toHaveCount(0);
  await page.getByRole("button", { name: "Save update policy" }).click();
  await expect(page.getByText("Update policy saved")).toBeVisible();
  expect(saved).toMatchObject({
    rollout_rings: [{ name: "canary", target_group_ids: ["grp-win"], rollout_percent: 10 }],
  });
});
