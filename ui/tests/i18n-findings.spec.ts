import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const findings = [
  {
    finding_id: "f-i18n-1", host_uuid: "h-i18n", severity: 5,
    title: "RSA-2048 signature is quantum-vulnerable", description: "Legacy RSA signature.",
    algorithm: "RSA-2048", asset_ref: "nginx.conf:12", status: "open", policy_rule_id: "JANUS-PQC-001",
    confidence: 0.94, created_at: "2027-01-02T15:04:05Z", updated_at: "2027-01-02T15:04:05Z",
  },
  {
    finding_id: "f-i18n-2", host_uuid: "h-i18n", severity: 4,
    title: "TLS 1.2 allowed on public listener", description: "TLS 1.3 required.",
    algorithm: "TLS1.2", asset_ref: "nginx.conf:20", status: "open", policy_rule_id: "JANUS-TLS-001",
    confidence: 0.88, created_at: "2027-01-02T15:04:05Z", updated_at: "2027-01-02T15:04:05Z",
  },
];

const asset = {
  host_uuid: "h-i18n", hostname: "i18n-host-01", os_name: "Linux", os_version: "24.04",
  arch: "x86_64", execution_mode: 1, last_seen: "2027-01-02T15:04:05Z", scan_progress: 100,
  status: "Idle", total_files_scanned: 120,
};

async function mockApi(page: Page) {
  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    const method = request.method();
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({
        status: 200,
        json: {
          assets: 1, components: 1, findings: 2, critical_findings: 1, high_findings: 1,
          open_migrations: 0, readiness_score: 62, stalled_agents: 0, algorithm_histogram: { "RSA-2048": 1, "TLS1.2": 1 },
        },
      });
    }
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [asset] });
    if (path === "/api/findings" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": "2" }, json: findings });
    }
    if (path === "/api/findings/views" || path.startsWith("/api/findings/views/")) return route.fulfill({ status: 404, json: { error: "not found" } });
    if (path === "/api/components") {
      return route.fulfill({
        status: 200, headers: { "X-Total-Count": "1" },
        json: [{ host_uuid: "h-i18n", telemetry_id: "scan-i18n", bom_ref: "nginx.conf:12", name: "nginx", version: "1", component_type: "binary", file_path: "/etc/nginx/nginx.conf", algorithms: ["RSA", "TLS1.2"], scan_finished_unix: 1798892645 }],
      });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/migrations") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/sla/metrics") return route.fulfill({ status: 200, json: { sla_assignments: { breach_finding_ids: ["f-i18n-1", "f-i18n-2"] } } });
    if (path === "/api/llm/status") return route.fulfill({ status: 200, json: { enabled: false } });
    return route.fulfill({ status: 200, json: [] });
  });
}

test("findings table toolbar, table, saved views and drawer follow the selected locale", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-overview") !== null);
  await expect(page.getByTestId("findings-pagination-summary")).toHaveText("Showing 1 to 2 of 2 findings");

  await expect(page.getByLabel("Search findings")).toHaveAttribute("placeholder", "Search findings...");
  await expect(page.getByLabel("Minimum finding confidence")).toBeVisible();
  await expect(page.getByRole("button", { name: "Download Findings CSV" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Download CBOM JSON" })).toBeVisible();
  await expect(page.locator('button[aria-label="Open HTML Report (opens in new tab)"]')).toBeVisible();
  await expect(page.getByRole("button", { name: /^SLA breached \(2\)$/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Saved finding views" })).toBeVisible();
  await expect(page.getByLabel("Saved views", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Saved view name")).toHaveAttribute("placeholder", "View name");
  await expect(page.getByRole("button", { name: "Save current view" })).toBeVisible();
  const bulk = page.getByRole("region", { name: "Bulk actions on findings" });
  await expect(bulk).toBeVisible();
  await expect(bulk.getByText("0 selected", { exact: true })).toBeVisible();
  await expect(bulk.getByRole("button", { name: "Select all critical" })).toBeVisible();
  await expect(bulk.getByRole("button", { name: "Select page" })).toBeVisible();
  await expect(bulk.getByRole("button", { name: "Accept risk" })).toBeVisible();
  await expect(bulk.getByRole("button", { name: "Mark remediated" })).toBeVisible();
  await expect(bulk.getByRole("button", { name: "False positive" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Finding", exact: true })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Asset", exact: true })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Rule", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Previous page" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Next page" })).toBeVisible();

  await page.getByRole("button", { name: /^Open finding RSA-2048 signature/ }).first().click();
  const drawer = page.getByTestId("finding-drawer");
  await expect(drawer).toBeVisible();
  for (const label of [
    "Scan Provenance", "Impacted Asset", "Source File Path", "Algorithm Observed",
    "Scanner Confidence Rating", "Telemetry Context", "Remediation Blueprint",
    "Resolution Steps", "Remediation Example",
  ]) {
    await expect(drawer.getByText(label, { exact: true })).toBeVisible();
  }
  await expect(drawer.getByText("AST-Aware (High Confidence)", { exact: true })).toBeVisible();
  await expect(drawer.getByText("Migrate signature scheme to post-quantum signature standards.", { exact: true })).toBeVisible();
  await expect(drawer.getByText("Re-evaluate signing key requirements in your certificates, trust stores, and application signatures.", { exact: true })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Accept risk for this finding" })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Mark finding as false positive" })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Mark finding as remediated" })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Close blueprint" })).toBeVisible();
  await drawer.getByRole("button", { name: "Close finding drawer" }).click();
  await expect(drawer).toHaveCount(0);

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByLabel("جستجوی یافته‌ها")).toHaveAttribute("placeholder", "جستجوی یافته‌ها...");
  await expect(page.getByRole("button", { name: "دانلود CSV یافته‌ها" })).toBeVisible();
  await expect(page.getByRole("button", { name: /نقض SLA/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "اقدامات گروهی روی یافته‌ها" })).toBeVisible();
  await expect(page.getByRole("button", { name: "انتخاب صفحه" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "یافته", exact: true })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "دارایی", exact: true })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "قاعده", exact: true })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "تاریخچه", exact: true })).toBeVisible();
  await expect(page.getByTestId("findings-pagination-summary")).toHaveText("نمایش ۱ تا ۲ از ۲ یافته");
  await expect(page.getByRole("button", { name: "صفحه بعدی" })).toBeVisible();

  // Local saved-view message uses tf interpolation in the active locale.
  await page.getByLabel("نام نمای ذخیره‌شده").fill("نما");
  await page.getByRole("button", { name: "ذخیره نمای فعلی" }).click();
  await expect(page.getByText("نمای «نما» ذخیره شد", { exact: true })).toBeVisible();

  await page.getByRole("button", { name: /^بازکردن یافته/ }).first().click();
  await expect(drawer).toBeVisible();
  for (const label of [
    "منشأ اسکن", "دارایی متأثر", "مسیر فایل منبع", "الگوریتم مشاهده‌شده",
    "امتیاز اطمینان اسکنر", "زمینه تله‌متری", "نقشه اصلاح", "مراحل رفع", "نمونه اصلاح",
  ]) {
    await expect(drawer.getByText(label, { exact: true })).toBeVisible();
  }
  await expect(drawer.getByText("آگاه از AST (اطمینان بالا)", { exact: true })).toBeVisible();
  await expect(drawer.getByText("طرح امضا را به استانداردهای امضای پساکوانتومی منتقل کنید.", { exact: true })).toBeVisible();
  await expect(drawer.getByText("الزامات کلید امضا را در گواهی‌ها، مخزن‌های اعتماد و امضاهای برنامه بازبینی کنید.", { exact: true })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "پذیرش ریسک برای این یافته" })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "علامت‌گذاری یافته به‌عنوان مثبت کاذب" })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "علامت‌گذاری یافته به‌عنوان اصلاح‌شده" })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "بستن نقشه" })).toBeVisible();
  await drawer.getByRole("button", { name: "بستن کشوی یافته" }).click();

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  await page.getByTestId("locale-select").selectOption("es");
  await expect(page.getByLabel("Buscar hallazgos")).toHaveAttribute("placeholder", "Buscar hallazgos...");
  await expect(page.getByRole("button", { name: "Descargar CSV de hallazgos" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Acciones masivas en hallazgos" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Seleccionar página" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Hallazgo", exact: true })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Activo", exact: true })).toBeVisible();
  await expect(page.getByTestId("findings-pagination-summary")).toContainText("Mostrando");
  await expect(page.getByRole("button", { name: "Página siguiente" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByLabel("搜索发现")).toHaveAttribute("placeholder", "搜索发现...");
  await expect(page.getByRole("button", { name: "下载发现 CSV" })).toBeVisible();
  await expect(page.getByRole("region", { name: "发现的批量操作" })).toBeVisible();
  await expect(page.getByRole("button", { name: "选择本页" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "发现", exact: true })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "资产", exact: true })).toBeVisible();
  await expect(page.getByTestId("findings-pagination-summary")).toContainText("显示第");
  await expect(page.getByRole("button", { name: "上一页" })).toBeVisible();

  await page.getByRole("button", { name: /^打开发现 TLS 1.2/ }).first().click();
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText("审查并现代化加密算法参数。", { exact: true })).toBeVisible();
  await expect(drawer.getByText("检查调用模块或协议配置。", { exact: true })).toBeVisible();
  await drawer.getByRole("button", { name: "关闭发现抽屉" }).click();
});
