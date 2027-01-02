import { expect, test } from "@playwright/test";

test("agent groups create, preview, edit and delete with config inheritance", async ({ page }) => {
  let groups: Array<Record<string, unknown>> = [];
  let bulkOps: Array<Record<string, unknown>> = [];
  const posts: Array<Record<string, unknown>> = [];
  const deletes: string[] = [];
  const bulkPosts: Array<Record<string, unknown>> = [];
  const rollbacks: string[] = [];
  let failNextCreate = false;

  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({
        status: 200,
        json: { assets: 1, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} },
      });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") {
      return route.fulfill({
        status: 200,
        headers: { "X-Total-Count": "1" },
        json: [
          {
            host_uuid: "host-win", hostname: "fin-win", os_name: "Windows Server 2022", os_version: "2022",
            arch: "x86_64", execution_mode: 1, last_seen: "2026-06-11T00:00:00Z", scan_progress: 0,
            current_scan_path: "", cpu_usage: 0, mem_usage: 0, status: "Idle", total_files_scanned: 0,
          },
        ],
      });
    }
    if (path === "/api/fleet/config") {
      return route.fulfill({ status: 200, json: { exclude_dirs: ".git", min_key_size: 2048, scan_schedule: "daily" } });
    }
    if (path === "/api/fleet/profiles") {
      return route.fulfill({
        status: 200,
        json: [
          { profile_id: "p-high", name: "High Security", exclude_dirs: "node_modules", min_key_size: 4096, scan_schedule: "hourly", llm_api_url: "https://llm.example/v1" },
        ],
      });
    }
    if (path === "/api/fleet/groups/bulk" && request.method() === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      bulkPosts.push(body);
      const scanLike = body.action === "scan-now" || body.action === "upgrade" || body.action === "rollback-upgrade";
      const opId = body.action === "scan-now" ? "op-1" : body.action === "upgrade" ? "op-3" : body.action === "rollback-upgrade" ? "op-4" : "op-2";
      const op = {
        operation_id: opId,
        group_id: body.group_id,
        group_name: "Finance Windows Servers",
        action: body.action,
        profile_id: body.profile_id,
        status: scanLike ? "queued" : "completed",
        total_items: 1,
        completed_items: scanLike ? 0 : 1,
        failed_items: 0,
        pending_items: scanLike ? 1 : 0,
        rolled_back_items: 0,
      };
      bulkOps = [op, ...bulkOps];
      return route.fulfill({ status: 202, json: op });
    }
    if (path === "/api/fleet/bulk-operations" && request.method() === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(bulkOps.length) }, json: bulkOps });
    }
    if (path.startsWith("/api/fleet/bulk-operations/") && path.endsWith("/rollback") && request.method() === "POST") {
      const id = path.split("/")[4];
      rollbacks.push(id);
      let rolled: Record<string, unknown> = {};
      bulkOps = bulkOps.map(op => {
        if (op.operation_id !== id) return op;
        rolled = {
          ...op, status: "rolled_back", completed_items: 0, pending_items: 0,
          rolled_back_items: op.total_items, rolled_back_at: "2027-07-01T10:00:00Z",
        };
        return rolled;
      });
      return route.fulfill({ status: 200, json: rolled });
    }
    if (path === "/api/fleet/groups" && request.method() === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(groups.length) }, json: groups });
    }
    if (path === "/api/fleet/groups" && request.method() === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      posts.push(body);
      if (failNextCreate) {
        failNextCreate = false;
        return route.fulfill({ status: 400, json: { error: "at least one selector is required" } });
      }
      const saved = {
        group_id: (body.group_id as string) || "grp-1",
        tenant_id: "default",
        name: body.name,
        description: body.description,
        priority: body.priority,
        enabled: body.enabled,
        profile_id: body.profile_id || undefined,
        match_tags: body.match_tags || [],
        match_business_services: body.match_business_services || [],
        match_criticalities: body.match_criticalities || [],
        match_os: body.match_os || [],
        static_host_uuids: body.static_host_uuids || [],
      };
      groups = body.group_id ? groups.map(g => (g.group_id === body.group_id ? saved : g)) : [saved];
      return route.fulfill({ status: 200, json: saved });
    }
    if (path === "/api/fleet/groups" && request.method() === "DELETE") {
      const id = url.searchParams.get("id") || "";
      deletes.push(id);
      groups = groups.filter(g => g.group_id !== id);
      return route.fulfill({ status: 200, json: { deleted: true, group_id: id } });
    }
    if (path === "/api/fleet/groups/members") {
      return route.fulfill({
        status: 200,
        headers: { "X-Total-Count": "1" },
        json: {
          group_id: url.searchParams.get("id"),
          count: 1,
          members: [
            { host_uuid: "host-win", hostname: "fin-win", os_name: "Windows Server 2022", business_service: "Finance", criticality: "critical", tags: ["prod"] },
          ],
        },
      });
    }
    if (path === "/api/retention") return route.fulfill({ status: 200, json: { retention_days: 90, auto_purge: true } });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.evaluate(() => document.getElementById("tab-fleet")?.click());

  const panel = page.getByTestId("fleet-groups-panel");
  await expect(panel.getByRole("heading", { name: "Agent Groups & Config Inheritance" })).toBeVisible();
  await expect(panel).toContainText("No agent groups configured.");

  await panel.getByLabel("Group name").fill("Finance Windows Servers");
  await panel.getByLabel("Description").fill("Finance Windows fleet");
  await panel.getByLabel("Priority (1 highest)").fill("25");
  await panel.getByLabel("Config profile").selectOption("p-high");
  await panel.getByLabel("Match OS (comma separated)").fill("windows");
  await panel.getByLabel("Match business services (comma separated)").fill("Finance");
  await panel.getByLabel("Match tags (comma separated)").fill("prod, pci, prod");
  await panel.getByLabel("Match criticalities (comma separated)").fill("critical");
  await panel.getByLabel("Static host UUIDs (comma separated, optional)").fill("host-static-1");
  await expect(panel.getByLabel("Group enabled")).toBeChecked();
  await panel.getByRole("button", { name: "Create group" }).click();

  await expect(panel.getByRole("status")).toContainText("Created agent group Finance Windows Servers (priority 25, enabled).");
  expect(posts).toHaveLength(1);
  expect(posts[0]).toMatchObject({
    name: "Finance Windows Servers",
    description: "Finance Windows fleet",
    priority: 25,
    enabled: true,
    profile_id: "p-high",
    match_os: ["windows"],
    match_business_services: ["Finance"],
    match_tags: ["prod", "pci", "prod"],
    match_criticalities: ["critical"],
    static_host_uuids: ["host-static-1"],
  });
  const list = panel.getByRole("list", { name: "Agent groups" });
  await expect(list).toContainText("Finance Windows Servers");
  await expect(list).toContainText("Profile: High Security");
  await expect(list).toContainText("OS: windows · Services: Finance · Tags: prod/pci/prod · Criticality: critical · Hosts: 1");

  await panel.getByRole("button", { name: "Preview members for Finance Windows Servers" }).click();
  const members = panel.getByTestId("fleet-group-members");
  await expect(members).toContainText("Finance Windows Servers: 1 matching agent");
  await expect(members).toContainText("fin-win (Windows Server 2022, Finance, critical)");

  await panel.getByRole("button", { name: "Edit group Finance Windows Servers" }).click();
  await expect(panel.getByLabel("Group name")).toHaveValue("Finance Windows Servers");
  await expect(panel.getByLabel("Config profile")).toHaveValue("p-high");
  await expect(panel.getByRole("button", { name: "Save group" })).toBeVisible();
  await panel.getByLabel("Priority (1 highest)").fill("40");
  await panel.getByLabel("Group enabled").uncheck();
  await panel.getByRole("button", { name: "Save group" }).click();
  await expect(panel.getByRole("status")).toContainText("Updated agent group Finance Windows Servers (priority 40, disabled).");
  expect(posts).toHaveLength(2);
  expect(posts[1]).toMatchObject({ group_id: "grp-1", priority: 40, enabled: false });
  await expect(list).toContainText("(priority 40, disabled)");

  // Group-targeted bulk operations: rescan and profile assignment with rollback.
  await panel.getByRole("button", { name: "Bulk rescan" }).click();
  await expect(panel.getByRole("status")).toContainText(
    "Bulk scan-now (op-1) for Finance Windows Servers: queued — 1 agent(s), 0 completed, 0 failed, 1 pending.",
  );
  expect(bulkPosts[0]).toEqual({ group_id: "grp-1", action: "scan-now" });
  const bulkPanel = panel.getByTestId("fleet-bulk-operations");
  await expect(bulkPanel).toContainText("scan-now · Finance Windows Servers · queued · 0/1 completed, 1 pending");

  await panel.getByRole("button", { name: "Apply profile to members" }).click();
  await expect(panel.getByRole("status")).toContainText(
    "Bulk assign-profile (op-2) for Finance Windows Servers: completed — 1 agent(s), 1 completed, 0 failed, 0 pending.",
  );
  expect(bulkPosts[1]).toEqual({ group_id: "grp-1", action: "assign-profile", profile_id: "p-high" });
  await expect(bulkPanel).toContainText("assign-profile · Finance Windows Servers · completed · 1/1 completed");
  await bulkPanel.getByRole("button", { name: "Rollback" }).click();
  await expect(panel.getByRole("status")).toContainText("Rollback op-2: rolled_back — 1 restored, 0 failed.");
  expect(rollbacks).toEqual(["op-2"]);
  await expect(bulkPanel).toContainText("rolled_back · 0/1 completed, 1 rolled back");
  await expect(bulkPanel.getByRole("button", { name: "Rollback" })).toHaveCount(0);

  await panel.getByRole("button", { name: "Bulk upgrade" }).click();
  await expect(panel.getByRole("status")).toContainText(
    "Bulk upgrade (op-3) for Finance Windows Servers: queued — 1 agent(s), 0 completed, 0 failed, 1 pending.",
  );
  expect(bulkPosts[2]).toEqual({ group_id: "grp-1", action: "upgrade" });
  await expect(bulkPanel).toContainText("upgrade · Finance Windows Servers · queued · 0/1 completed, 1 pending");

  await panel.getByRole("button", { name: "Rollback upgrade" }).click();
  await expect(panel.getByRole("status")).toContainText(
    "Bulk rollback-upgrade (op-4) for Finance Windows Servers: queued — 1 agent(s), 0 completed, 0 failed, 1 pending.",
  );
  expect(bulkPosts[3]).toEqual({ group_id: "grp-1", action: "rollback-upgrade" });
  await expect(bulkPanel).toContainText("rollback-upgrade · Finance Windows Servers · queued · 0/1 completed, 1 pending");

  await panel.getByRole("button", { name: "Delete group Finance Windows Servers" }).click();
  await expect(panel.getByRole("status")).toContainText("Deleted agent group Finance Windows Servers.");
  expect(deletes).toEqual(["grp-1"]);
  await expect(list).toContainText("No agent groups configured.");
  await expect(panel.getByTestId("fleet-group-members")).toHaveCount(0);

  // Server validation errors are surfaced inline.
  failNextCreate = true;
  await panel.getByLabel("Group name").fill("Selector missing");
  await panel.getByRole("button", { name: "Create group" }).click();
  await expect(panel.getByRole("alert")).toContainText("at least one selector is required");
  await expect(list).toContainText("No agent groups configured.");
});
