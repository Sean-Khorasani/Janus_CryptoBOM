import { expect, test } from "@playwright/test";

test("Organization tab manages department hierarchy", async ({ page }) => {
  const departments = [
    {
      department_id: "dept-root",
      tenant_id: "default",
      code: "eng",
      name: "Engineering",
      description: "Core systems",
      manager: "alice",
      cost_center: "CC-100",
      depth: 0,
      path: "Engineering",
      created_by: "admin",
      updated_by: "admin",
      created_at: "2027-01-10T00:00:00Z",
      updated_at: "2027-01-10T00:00:00Z",
    },
    {
      department_id: "dept-child",
      tenant_id: "default",
      parent_id: "dept-root",
      code: "platform",
      name: "Platform",
      description: "Runtime platform",
      manager: "bob",
      cost_center: "CC-200",
      depth: 1,
      path: "Engineering / Platform",
      created_by: "admin",
      updated_by: "admin",
      created_at: "2027-01-10T00:00:00Z",
      updated_at: "2027-01-10T00:00:00Z",
    },
  ] as Array<Record<string, unknown>>;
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
    if (path === "/api/departments" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(departments.length) }, json: departments });
    }
    if (path === "/api/org/rollup" && method === "GET") {
      return route.fulfill({
        status: 200,
        json: {
          departments: [
            { department_id: "dept-root", direct_assets: 1, total_assets: 3, total_open_findings: 4, total_critical_findings: 1, total_high_findings: 2 },
            { department_id: "dept-child", direct_assets: 1, total_assets: 2, total_open_findings: 2, total_critical_findings: 1, total_high_findings: 1 },
          ],
          unassigned: { assets: 1, open_findings: 1, critical_findings: 0, high_findings: 1 },
        },
      });
    }
    if (path === "/api/departments" && method === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      captured.create = body;
      const parent = departments.find(item => item.department_id === body.parent_id);
      const saved = {
        department_id: "dept-3",
        tenant_id: "default",
        parent_id: body.parent_id ? String(body.parent_id) : undefined,
        code: String(body.code),
        name: String(body.name),
        description: String(body.description || ""),
        manager: String(body.manager || ""),
        cost_center: String(body.cost_center || ""),
        depth: parent ? Number(parent.depth || 0) + 1 : 0,
        path: parent ? `${String(parent.path)} / ${String(body.name)}` : String(body.name),
        created_by: "admin",
        updated_by: "admin",
        created_at: "2027-01-21T00:00:00Z",
        updated_at: "2027-01-21T00:00:00Z",
      };
      departments.push(saved);
      return route.fulfill({ status: 201, json: saved });
    }
    if (path.startsWith("/api/departments/") && method === "PUT") {
      const id = path.slice("/api/departments/".length);
      const body = request.postDataJSON() as Record<string, unknown>;
      captured.update = { id, ...body };
      const entry = departments.find(item => item.department_id === id);
      if (!entry) return route.fulfill({ status: 404, json: { error: "department not found" } });
      const parent = departments.find(item => item.department_id === body.parent_id);
      entry.code = String(body.code);
      entry.name = String(body.name);
      entry.description = String(body.description || "");
      entry.manager = String(body.manager || "");
      entry.cost_center = String(body.cost_center || "");
      entry.parent_id = body.parent_id ? String(body.parent_id) : undefined;
      entry.depth = parent ? Number(parent.depth || 0) + 1 : 0;
      entry.path = parent ? `${String(parent.path)} / ${String(body.name)}` : String(body.name);
      entry.updated_by = "admin";
      return route.fulfill({ status: 200, json: entry });
    }
    if (path.startsWith("/api/departments/") && method === "DELETE") {
      const id = path.slice("/api/departments/".length);
      if (departments.some(item => item.parent_id === id)) {
        return route.fulfill({ status: 409, json: { error: "department has child departments" } });
      }
      captured.delete = id;
      const index = departments.findIndex(item => item.department_id === id);
      if (index >= 0) departments.splice(index, 1);
      return route.fulfill({ status: 200, json: { deleted: true, department_id: id } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-org") !== null);
  await page.evaluate(() => document.getElementById("tab-org")?.click());

  await expect(page.getByRole("heading", { name: "Organization Hierarchy" })).toBeVisible();
  const rootRow = page.getByTestId("department-dept-root");
  const childRow = page.getByTestId("department-dept-child");
  await expect(rootRow).toContainText("Engineering");
  await expect(rootRow).toContainText("CC-100");
  await expect(childRow).toContainText("Platform");
  await expect(childRow).toContainText("Engineering / Platform");
  await expect(childRow).toContainText("bob");
  await expect(page.getByTestId("department-assets-dept-root")).toHaveText("1 / 3");
  await expect(page.getByTestId("department-findings-dept-root")).toHaveText("4");
  await expect(page.getByTestId("departments-unassigned")).toContainText("Unassigned assets: 1 (1 open findings)");

  await page.getByLabel("Department code").fill("security");
  await page.getByLabel("Department name").fill("Security");
  await page.getByLabel("Department parent").selectOption("dept-root");
  await page.getByLabel("Department manager").fill("carol");
  await page.getByLabel("Department cost center").fill("CC-300");
  await page.getByLabel("Department description").fill("AppSec team");
  await page.getByRole("button", { name: "Create department" }).click();

  await expect(page.getByText('Department "Security" created.')).toBeVisible();
  const createdRow = page.getByTestId("department-dept-3");
  await expect(createdRow).toContainText("Security");
  await expect(createdRow).toContainText("Engineering / Security");
  await expect(createdRow).toContainText("carol");
  expect(captured.create).toMatchObject({
    code: "security",
    name: "Security",
    parent_id: "dept-root",
    manager: "carol",
    cost_center: "CC-300",
    description: "AppSec team",
  });

  await page.getByRole("button", { name: "Delete department Engineering" }).click();
  await expect(page.getByText("Delete failed: department has child departments")).toBeVisible();
  await expect(rootRow).toBeVisible();

  await page.getByRole("button", { name: "Edit department Platform" }).click();
  await expect(page.getByLabel("Department code")).toHaveValue("platform");
  await page.getByLabel("Department name").fill("Platform Engineering");
  await page.getByLabel("Department parent").selectOption("");
  await page.getByRole("button", { name: "Update department" }).click();
  await expect(page.getByText('Department "Platform Engineering" updated.')).toBeVisible();
  expect(captured.update).toMatchObject({ id: "dept-child", name: "Platform Engineering", parent_id: "" });
  await expect(childRow).toContainText("Platform Engineering");
  await expect(childRow).not.toContainText("Engineering / Platform");

  await page.getByRole("button", { name: "Delete department Security" }).click();
  await expect(page.getByText('Department "Security" deleted.')).toBeVisible();
  await expect(page.getByTestId("department-dept-3")).toHaveCount(0);
  expect(captured.delete).toBe("dept-3");

  await page.getByRole("button", { name: "Delete department Engineering" }).click();
  await expect(page.getByText('Department "Engineering" deleted.')).toBeVisible();
  await expect(rootRow).toHaveCount(0);
});

test("Non-admin sees organization hierarchy read-only", async ({ page }) => {
  const departments = [
    {
      department_id: "dept-view",
      tenant_id: "default",
      code: "finance",
      name: "Finance",
      description: "Shared view",
      manager: "alice",
      cost_center: "CC-900",
      depth: 0,
      path: "Finance",
      created_at: "2027-01-10T00:00:00Z",
      updated_at: "2027-01-10T00:00:00Z",
    },
  ];
  await page.route("**/api/**", route => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/departments") return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: departments });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-org") !== null);
  await page.evaluate(() => localStorage.setItem("janus_role", "operator"));
  await page.reload();
  await page.waitForFunction(() => document.getElementById("tab-org") !== null);
  await page.evaluate(() => document.getElementById("tab-org")?.click());

  await expect(page.getByRole("heading", { name: "Organization Hierarchy" })).toBeVisible();
  await expect(page.getByTestId("department-dept-view")).toContainText("Finance");
  await expect(page.getByLabel("Department code")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Edit department Finance" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Delete department Finance" })).toHaveCount(0);
  await expect(page.getByText("Administrator role is required to create, update or delete departments.")).toBeVisible();
});
