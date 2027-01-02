import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const agent = {
  host_uuid: "agent-1", hostname: "finance-linux-01", os_name: "Linux", os_version: "24.04",
  arch: "x86_64", execution_mode: 1, last_seen: "2027-01-02T15:04:05Z", scan_progress: 42,
  current_scan_path: "/srv/app", cpu_usage: 2, mem_usage: 20, status: "Idle",
  total_files_scanned: 1234, files_skipped: 3, agent_version: "1.2.3", observed_ip: "10.0.0.1",
  dns_name: "finance-linux-01.example.test", first_registered_at: "2027-01-01T00:00:00Z",
  last_registered_at: "2027-01-02T15:00:00Z", last_scan_id: "scan-1",
  last_scan_finished: "2027-01-02T15:00:00Z", last_scan_severity: 5, open_findings: 2,
};

test("Fleet Command agent inventory and details follow the selected locale", async ({ page }) => {
  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 1, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [agent] });
    if (path === "/api/agents/agent-1/scans") {
      return route.fulfill({ status: 200, json: [{ scan_id: "scan-1", scan_finished: "2027-01-02T15:00:00Z", status: "completed", finding_count: 0, max_severity: 5 }] });
    }
    if (path === "/api/agents/agent-1/connections") {
      return route.fulfill({ status: 200, json: [{ session_id: "s-1", connected_at: "2027-01-02T14:00:00Z", last_seen: "2027-01-02T15:00:00Z", observed_ip: "10.0.0.1", agent_version: "1.2.3", status: "connected" }] });
    }
    if (path === "/api/reports/scan-1/findings") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/findings") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/components") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/migrations") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/sla/metrics") return route.fulfill({ status: 200, json: {} });
    if (path === "/api/llm/status") return route.fulfill({ status: 200, json: { enabled: false } });
    if (path === "/api/ws/ticket") return route.fulfill({ status: 200, json: { ticket: "ticket-1" } });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.locator("#tab-fleet").click();

  const inventory = page.getByTestId("agent-inventory");
  await expect(inventory.getByRole("heading", { name: "Agent Inventory" })).toBeVisible();
  await expect(page.getByText("Server-paginated fleet inventory. Showing 1 of 1 agents.", { exact: true })).toBeVisible();
  await expect(page.getByPlaceholder("Search all agent fields")).toBeVisible();
  await expect(page.getByLabel("Filter by agent state")).toBeVisible();
  await expect(page.getByLabel("Filter by agent risk severity")).toHaveCount(0);
  await expect(page.getByLabel("Filter by risk severity")).toBeVisible();
  await expect(page.getByLabel("Last connection from")).toBeVisible();
  await expect(page.getByLabel("Last connection to")).toBeVisible();
  for (const header of ["Agent", "OS / Version", "IP / DNS", "Agent Version", "State", "Progress", "Last Scan Risk", "Open Findings"]) {
    await expect(inventory.getByRole("columnheader", { name: header, exact: true })).toBeVisible();
  }
  await expect(inventory.getByRole("columnheader", { name: /^Last Connection/ })).toBeVisible();
  await page.getByLabel("Select finance-linux-01").first().check();
  const bulk = page.getByRole("region", { name: "Bulk agent operations" });
  await expect(bulk).toContainText("1 agent selected");
  await expect(bulk.getByRole("button", { name: "Export findings (CSV)" })).toBeVisible();
  await expect(bulk.getByRole("button", { name: "Clear selection" })).toBeVisible();
  await bulk.getByRole("button", { name: "Clear selection" }).click();

  await page.getByTestId("fleet-inventory-row-agent-1").click();
  const drawer = page.getByRole("dialog", { name: "Agent details finance-linux-01" });
  await expect(drawer).toBeVisible();
  for (const label of ["Identity", "Network", "Registered", "Current progress", "Files"]) {
    await expect(drawer.locator("dt", { hasText: label })).toBeVisible();
  }
  await expect(drawer.getByRole("heading", { name: "Latest Scan Findings" })).toBeVisible();
  await expect(drawer.getByText("The latest completed scan reported no findings.", { exact: true })).toBeVisible();
  await expect(drawer.getByRole("heading", { name: "Scan History" })).toBeVisible();
  await expect(drawer.getByRole("heading", { name: "Connection History" })).toBeVisible();
  await expect(drawer.getByText("1,234 scanned · 3 unchanged skipped", { exact: true })).toBeVisible();
  await expect(drawer.getByText("Active", { exact: true })).toBeVisible();
  await drawer.getByRole("button", { name: "Close agent details" }).click();

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(inventory.getByRole("heading", { name: "فهرست عامل‌ها" })).toBeVisible();
  await expect(page.getByText("فهرست ناوگان با صفحه‌بندی سرور. نمایش ۱ از ۱ عامل.", { exact: true })).toBeVisible();
  await expect(page.getByPlaceholder("جستجو در همه فیلدهای عامل")).toBeVisible();
  await expect(page.getByLabel("فیلتر بر اساس وضعیت عامل")).toBeVisible();
  await expect(page.getByLabel("فیلتر بر اساس شدت ریسک")).toBeVisible();
  for (const header of ["عامل", "سیستم‌عامل / نسخه", "نسخه عامل", "ریسک آخرین اسکن", "یافته‌های باز"]) {
    await expect(inventory.getByRole("columnheader", { name: header, exact: true }).first()).toBeVisible();
  }
  await page.getByLabel("انتخاب finance-linux-01").first().check();
  const faBulk = page.getByRole("region", { name: "عملیات گروهی عامل‌ها" });
  await expect(faBulk).toContainText("۱ عامل انتخاب‌شده");
  await expect(faBulk.getByRole("button", { name: "برون‌بری یافته‌ها (CSV)" })).toBeVisible();
  await expect(faBulk.getByRole("button", { name: "پاک کردن انتخاب" })).toBeVisible();
  await faBulk.getByRole("button", { name: "پاک کردن انتخاب" }).click();

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  await page.getByTestId("fleet-inventory-row-agent-1").click();
  const faDrawer = page.getByRole("dialog", { name: "جزئیات عامل finance-linux-01" });
  await expect(faDrawer).toBeVisible();
  for (const label of ["هویت", "شبکه", "ثبت‌شده", "پیشرفت فعلی", "فایل‌ها"]) {
    await expect(faDrawer.locator("dt", { hasText: label })).toBeVisible();
  }
  await expect(faDrawer.getByRole("heading", { name: "یافته‌های آخرین اسکن" })).toBeVisible();
  await expect(faDrawer.getByRole("heading", { name: "تاریخچه اسکن" })).toBeVisible();
  await expect(faDrawer.getByRole("heading", { name: "تاریخچه اتصال" })).toBeVisible();
  await expect(faDrawer.getByText("۱٬۲۳۴ اسکن‌شده · ۳ بدون‌تغییر ردشده", { exact: true })).toBeVisible();
  await faDrawer.getByRole("button", { name: "بستن جزئیات عامل" }).click();

  await page.getByTestId("locale-select").selectOption("es");
  await expect(inventory.getByRole("heading", { name: "Inventario de agentes" })).toBeVisible();
  await expect(page.getByLabel("Filtrar por estado del agente")).toBeVisible();
  await expect(inventory.getByRole("columnheader", { name: "Riesgo del último escaneo", exact: true })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(inventory.getByRole("heading", { name: "代理清单" })).toBeVisible();
  await expect(page.getByLabel("按代理状态筛选")).toBeVisible();
  await expect(inventory.getByRole("columnheader", { name: "最近扫描风险", exact: true })).toBeVisible();
});
