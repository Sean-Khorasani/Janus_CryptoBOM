import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const asset = {
  host_uuid: "cbom-agent", hostname: "cbom-linux-01", os_name: "Linux", os_version: "24.04",
  arch: "x86_64", execution_mode: 2, last_seen: "2027-01-02T15:04:05Z", scan_progress: 100,
  status: "Idle", total_files_scanned: 120,
};

const finding = {
  finding_id: "cbom-finding-1", host_uuid: "cbom-agent", severity: 5,
  title: "RSA-2048 signature is quantum-vulnerable", description: "Legacy RSA signature.",
  algorithm: "RSA-2048", asset_ref: "nginx.conf:12", status: "open", policy_rule_id: "JANUS-PQC-001",
  confidence: 0.94, created_at: "2027-01-02T15:04:05Z", updated_at: "2027-01-02T15:04:05Z",
};

const components = Array.from({ length: 13 }, (_, index) => {
  const n = index + 1;
  const padded = String(n).padStart(2, "0");
  return {
    host_uuid: "cbom-agent", telemetry_id: "scan-cbom", bom_ref: `pkg:generic/cbom-component-${padded}@1`,
    name: `cbom-component-${padded}`, version: "1", component_type: n % 2 === 0 ? "library" : "binary",
    file_path: `/srv/app/cbom-${padded}.bin`, language: "go", algorithms: n % 3 === 0 ? ["SHA-1"] : ["RSA"],
    dependencies: [], reachable: false, scan_finished_unix: 1798892645,
  };
});

async function mockApi(page: Page, empty = false) {
  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({
        status: 200,
        json: {
          assets: empty ? 0 : 1, components: empty ? 0 : 13, findings: empty ? 0 : 1,
          critical_findings: empty ? 0 : 1, high_findings: 0, open_migrations: 0,
          readiness_score: empty ? 100 : 62, stalled_agents: 0, algorithm_histogram: empty ? {} : { "RSA-2048": 1 },
        },
      });
    }
    if (path === "/api/assets") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": empty ? "0" : "1" }, json: empty ? [] : [asset] });
    }
    if (path === "/api/findings" && request.method() === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": empty ? "0" : "1" }, json: empty ? [] : [finding] });
    }
    if (path === "/api/components" && request.method() === "GET") {
      if (empty) return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
      const search = (url.searchParams.get("search") || "").toLowerCase();
      const rows = components.filter(c =>
        !search || [c.name, c.file_path, c.bom_ref].some(value => value.toLowerCase().includes(search))
      );
      if (url.searchParams.has("limit")) {
        const limit = Number(url.searchParams.get("limit") || "12");
        const offset = Number(url.searchParams.get("offset") || "0");
        return route.fulfill({
          status: 200, headers: { "X-Total-Count": String(rows.length) },
          json: rows.slice(offset, offset + limit),
        });
      }
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(rows.length) }, json: rows });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/migrations") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/sla/metrics") return route.fulfill({ status: 200, json: {} });
    if (path === "/api/llm/status") return route.fulfill({ status: 200, json: { enabled: false } });
    return route.fulfill({ status: 200, json: [] });
  });
}

test("CBOM viewer labels, table headers and pagination follow the selected locale", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cbom") !== null);
  await page.locator("#tab-cbom").click();

  await expect(page.getByRole("heading", { name: "Asset Inventory" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "CBOM Findings Matrix" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Platform" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Remediation Progress" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Last Seen" })).toBeVisible();
  await expect(page.getByText("Active", { exact: true })).toBeVisible();
  await expect(page.getByTestId("remediation-progress").first()).toHaveText("0/1 findings remediated");
  await expect(page.getByTestId("components-pagination-summary")).toHaveText("Showing 1 to 12 of 13 components");
  await expect(page.getByLabel("Search CBOM components")).toHaveAttribute("placeholder", "Search components...");
  await expect(page.getByRole("button", { name: "Next component page" })).toBeVisible();
  await page.getByRole("button", { name: "Next component page" }).click();
  await expect(page.getByTestId("components-pagination-summary")).toHaveText("Showing 13 to 13 of 13 components");

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByRole("heading", { name: "فهرست دارایی‌ها" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "ماتریس یافته‌های CBOM" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "پلتفرم" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "حالت" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "پیشرفت اصلاح" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "آخرین مشاهده" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "مؤلفه" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "الگوریتم‌ها" })).toBeVisible();
  await expect(page.getByText("فعال", { exact: true })).toBeVisible();
  await expect(page.getByTestId("remediation-progress").first()).toHaveText("۰/۱ یافته اصلاح‌شده");
  await expect(page.getByLabel("جستجوی مؤلفه‌های CBOM")).toHaveAttribute("placeholder", "جستجوی مؤلفه‌ها...");
  await expect(page.getByRole("button", { name: "صفحه بعدی مؤلفه‌ها" })).toBeVisible();
  await expect(page.getByRole("button", { name: "صفحه قبلی مؤلفه‌ها" })).toBeVisible();
  await expect(page.getByTestId("components-pagination-summary")).toHaveText("نمایش ۱۳ تا ۱۳ از ۱۳ مؤلفه");

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  await page.getByLabel("جستجوی مؤلفه‌های CBOM").fill("no-such-component");
  await expect(page.getByText("هیچ مؤلفه‌ای با جستجوی شما مطابقت ندارد", { exact: true })).toBeVisible();
  await page.getByLabel("جستجوی مؤلفه‌های CBOM").fill("");

  await page.getByTestId("locale-select").selectOption("es");
  await expect(page.getByRole("heading", { name: "Inventario de activos" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Matriz de hallazgos CBOM" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Plataforma" })).toBeVisible();
  await expect(page.getByLabel("Buscar componentes CBOM")).toHaveAttribute("placeholder", "Buscar componentes...");
  await expect(page.getByTestId("components-pagination-summary")).toContainText("Mostrando");
  await expect(page.getByRole("button", { name: "Página siguiente de componentes" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Página anterior de componentes" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByRole("heading", { name: "资产清单" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "CBOM 发现矩阵" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "平台" })).toBeVisible();
  await expect(page.getByLabel("搜索 CBOM 组件")).toHaveAttribute("placeholder", "搜索组件...");
  await expect(page.getByTestId("components-pagination-summary")).toContainText("显示第");
  await expect(page.getByRole("button", { name: "组件下一页" })).toBeVisible();
  await expect(page.getByRole("button", { name: "组件上一页" })).toBeVisible();
});

test("CBOM empty states are localized", async ({ page }) => {
  await mockApi(page, true);
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cbom") !== null);
  await page.locator("#tab-cbom").click();
  await expect(page.getByText("No agents registered", { exact: true })).toBeVisible();
  await expect(page.getByText("No CBOM components received", { exact: true })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.getByText("هیچ عاملی ثبت نشده است", { exact: true })).toBeVisible();
  await expect(page.getByText("هیچ مؤلفه CBOM دریافت نشد", { exact: true })).toBeVisible();
});
