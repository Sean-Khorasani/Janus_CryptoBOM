import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const departments = [
  {
    department_id: "dept-root", tenant_id: "default", code: "eng", name: "Engineering",
    description: "Core systems", manager: "alice", cost_center: "CC-100", depth: 0, path: "Engineering",
    created_by: "admin", updated_by: "admin", created_at: "2027-01-10T00:00:00Z", updated_at: "2027-01-10T00:00:00Z",
  },
  {
    department_id: "dept-child", tenant_id: "default", parent_id: "dept-root", code: "platform", name: "Platform",
    description: "Runtime platform", manager: "bob", cost_center: "CC-200", depth: 1, path: "Engineering / Platform",
    created_by: "admin", updated_by: "admin", created_at: "2027-01-10T00:00:00Z", updated_at: "2027-01-10T00:00:00Z",
  },
];

test("Organization tab hierarchy and department form follow the selected locale", async ({ page }) => {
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
          unassigned: { assets: 1, open_findings: 1 },
        },
      });
    }
    if (path === "/api/departments" && method === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      return route.fulfill({
        status: 201,
        json: {
          department_id: "dept-new", tenant_id: "default", parent_id: body.parent_id || undefined,
          code: String(body.code), name: String(body.name), description: String(body.description || ""),
          manager: String(body.manager || ""), cost_center: String(body.cost_center || ""), depth: 1,
          path: `Engineering / ${String(body.name)}`, created_by: "admin", updated_by: "admin",
          created_at: "2027-01-21T00:00:00Z", updated_at: "2027-01-21T00:00:00Z",
        },
      });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-org") !== null);
  await page.locator("#tab-org").click();

  await expect(page.getByRole("heading", { name: "Organization Hierarchy" })).toBeVisible();
  await expect(page.getByLabel("Department code")).toBeVisible();
  await expect(page.getByRole("button", { name: "Create department" })).toBeVisible();
  await expect(page.getByTestId("departments-unassigned")).toHaveText("Unassigned assets: 1 (1 open findings)");
  await expect(page.getByRole("columnheader", { name: "Assets (direct / total)", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Edit department Engineering" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Delete department Platform" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByRole("heading", { name: "سلسله‌مراتب سازمان" })).toBeVisible();
  await expect(page.getByTestId("departments-unassigned")).toHaveText("دارایی‌های تخصیص‌نیافته: ۱ (۱ یافته باز)");
  await expect(page.getByLabel("کد بخش")).toBeVisible();
  await expect(page.getByLabel("نام بخش")).toBeVisible();
  await expect(page.getByLabel("بخش والد")).toBeVisible();
  await expect(page.getByLabel("مدیر بخش")).toBeVisible();
  await expect(page.getByLabel("مرکز هزینه بخش")).toBeVisible();
  await expect(page.getByLabel("توضیحات بخش")).toBeVisible();
  await expect(page.getByRole("button", { name: "ایجاد بخش" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "بخش", exact: true })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "مسیر", exact: true })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "دارایی‌ها (مستقیم / کل)", exact: true })).toBeVisible();
  await expect(page.getByTestId("department-assets-dept-root")).toHaveText("۱ / ۳");
  await expect(page.getByRole("button", { name: "ویرایش بخش Engineering" })).toBeVisible();
  await expect(page.getByRole("button", { name: "حذف بخش Platform" })).toBeVisible();

  // Created status message uses translated strings/interpolation.
  await page.getByLabel("کد بخش").fill("security");
  await page.getByLabel("نام بخش").fill("امنیت");
  await page.getByLabel("بخش والد").selectOption("dept-root");
  await page.getByLabel("مدیر بخش").fill("carol");
  await page.getByLabel("مرکز هزینه بخش").fill("CC-300");
  await page.getByLabel("توضیحات بخش").fill("تیم امنیت");
  await page.getByRole("button", { name: "ایجاد بخش" }).click();
  await expect(page.getByText("بخش «امنیت» ایجاد شد.", { exact: true })).toBeVisible();

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  await page.getByTestId("locale-select").selectOption("es");
  await expect(page.getByRole("heading", { name: "Jerarquía organizacional" })).toBeVisible();
  await expect(page.getByLabel("Código del departamento")).toBeVisible();
  await expect(page.getByRole("button", { name: "Crear departamento" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Departamento", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Editar departamento Engineering" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByRole("heading", { name: "组织层级" })).toBeVisible();
  await expect(page.getByLabel("部门代码")).toBeVisible();
  await expect(page.getByRole("button", { name: "创建部门" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "部门", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "编辑部门 Engineering" })).toBeVisible();
});
