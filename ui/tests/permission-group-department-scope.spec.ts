import { expect, test } from "@playwright/test";

test("settings and admin creates a department-scoped inventory permission group", async ({ page }) => {
  const departments = [
    { department_id: "dept-root", name: "Engineering", code: "eng" },
    { department_id: "dept-child", name: "Platform", code: "platform" },
  ];
  const permissions = [
    { name: "inventory:read", description: "View assets and inventory" },
    { name: "inventory:write", description: "Manage asset metadata and imports" },
    { name: "findings:read", description: "View findings" },
    { name: "cases:read", description: "View SOC cases" },
  ];
  const groups: Array<Record<string, unknown>> = [];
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
    if (path === "/api/admin/release-check") return route.fulfill({ status: 200, json: { release_ready: true, checks: [] } });
    if (path === "/api/departments" && method === "GET") return route.fulfill({ status: 200, json: departments });
    if (path === "/api/admin/permissions") return route.fulfill({ status: 200, json: { permissions } });
    if (path === "/api/admin/permission-groups") {
      if (method === "GET") return route.fulfill({ status: 200, json: groups });
      if (method === "POST") {
        captured.group = request.postDataJSON();
        const body = captured.group as { name: string; description: string; permissions: string[]; department_id: string };
        const saved = {
          group_id: "pg-dept",
          name: body.name,
          description: body.description,
          permissions: body.permissions,
          department_id: body.department_id
        };
        groups.push(saved);
        return route.fulfill({ status: 201, json: saved });
      }
    }
    if (path.startsWith("/api/admin/permission-groups/")) {
      const groupID = decodeURIComponent(path.slice("/api/admin/permission-groups/".length));
      const idx = groups.findIndex(group => group.group_id === groupID);
      if (method === "PUT") {
        captured.groupUpdate = request.postDataJSON();
        const body = captured.groupUpdate as { name: string; description: string; permissions: string[]; department_id: string };
        if (idx >= 0) groups[idx] = { ...groups[idx], ...body };
        return route.fulfill({ status: 200, json: groups[idx] });
      }
      if (method === "DELETE") {
        if (idx >= 0) groups.splice(idx, 1);
        return route.fulfill({ status: 200, json: { deleted: true, group_id: groupID } });
      }
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());
  await expect(page.getByRole("heading", { name: "Permission groups" })).toBeVisible();

  await page.getByLabel("Permission group name").fill("Platform Inventory");
  await page.getByLabel("Permission group description").fill("Scoped to Platform");
  await page.getByLabel("Permission group department").selectOption("dept-child");
  await expect(page.getByText("Department-scoped groups support inventory:read, inventory:write, findings:read, findings:write, cases:read and cases:write only.")).toBeVisible();
  await page.getByLabel("Permission inventory:read").check();
  await page.getByLabel("Permission inventory:write").check();
  await page.getByLabel("Permission findings:read").check();
  await page.getByLabel("Permission cases:read").check();
  await page.getByRole("button", { name: "Create permission group" }).click();
  await expect(page.getByText("Created permission group Platform Inventory")).toBeVisible();
  expect(captured.group).toEqual({
    name: "Platform Inventory",
    description: "Scoped to Platform",
    permissions: ["inventory:read", "inventory:write", "findings:read", "cases:read"],
    department_id: "dept-child"
  });
  const createdRow = page.getByRole("row").filter({ hasText: "Platform Inventory" });
  await expect(createdRow).toContainText("Platform");
  await expect(createdRow).toContainText("inventory:read, inventory:write, findings:read, cases:read");

  await page.getByRole("button", { name: "Edit permission group Platform Inventory" }).click();
  await expect(page.getByLabel("Permission group department")).toHaveValue("dept-child");
  await page.getByLabel("Permission group department").selectOption("dept-root");
  await page.getByRole("button", { name: "Update permission group" }).click();
  await expect(page.getByText("Updated permission group Platform Inventory")).toBeVisible();
  expect(captured.groupUpdate).toEqual({
    name: "Platform Inventory",
    description: "Scoped to Platform",
    permissions: ["inventory:read", "inventory:write", "findings:read", "cases:read"],
    department_id: "dept-root"
  });
  await expect(page.getByRole("row").filter({ hasText: "Platform Inventory" })).toContainText("Engineering");
});
