import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const asset = {
  host_uuid: "agent-1", hostname: "finance-linux-01", os_name: "Linux", os_version: "24.04",
  arch: "x86_64", execution_mode: 1, last_seen: "2027-01-02T15:04:05Z", scan_progress: 42,
  current_scan_path: "", cpu_usage: 2, mem_usage: 20, status: "Scanning",
  total_files_scanned: 1234, agent_version: "1.2.3", observed_ip: "10.0.0.1",
  dns_name: "finance-linux-01.example.test", first_registered_at: "2027-01-01T00:00:00Z",
  last_registered_at: "2027-01-02T15:04:05Z", last_scan_id: "scan-1",
  last_scan_finished: "2027-01-02T15:00:00Z", last_scan_severity: 5, open_findings: 2,
};

const findings = [
  {
    finding_id: "f-1", host_uuid: "agent-1", severity: 5, title: "RSA-2048 signature is quantum-vulnerable",
    description: "Legacy RSA signature.", algorithm: "RSA-2048", asset_ref: "nginx.conf:12", status: "open",
    policy_rule_id: "JANUS-PQC-001", confidence: 0.94, created_at: "2027-01-02T15:04:05Z",
  },
  {
    finding_id: "f-2", host_uuid: "agent-1", severity: 4, title: "TLS 1.2 allowed on public listener",
    description: "TLS 1.3 required.", algorithm: "TLS1.2", asset_ref: "nginx.conf:20", status: "open",
    policy_rule_id: "JANUS-TLS-001", confidence: 0.88, created_at: "2027-01-02T15:04:05Z",
  },
];

const components = [{
  host_uuid: "agent-1", telemetry_id: "scan-1", bom_ref: "nginx.conf:12", name: "nginx",
  version: "1.0", component_type: "binary", file_path: "/etc/nginx/nginx.conf",
  algorithms: ["RSA", "TLS1.2"], scan_finished_unix: 1798892645,
}];

async function mockApi(page: Page, empty = false) {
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
          assets: empty ? 0 : 1, components: empty ? 0 : 1, findings: empty ? 0 : 2,
          critical_findings: empty ? 0 : 1, high_findings: empty ? 0 : 1, open_migrations: 0,
          readiness_score: 62, stalled_agents: 0, algorithm_histogram: empty ? {} : { "RSA-2048": 1 },
        },
      });
    }
    if (path === "/api/assets") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": empty ? "0" : "1" }, json: empty ? [] : [asset] });
    }
    if (path === "/api/findings" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": empty ? "0" : "2" }, json: empty ? [] : findings });
    }
    if (path === "/api/components" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": empty ? "0" : "1" }, json: empty ? [] : components });
    }
    if (path === "/api/agents/agent-1/commands" && method === "POST") {
      return route.fulfill({ status: 202, json: { status: "queued", command_id: "cmd-1" } });
    }
    if (path === "/api/agents/agent-1/commands/cmd-1") {
      return route.fulfill({ status: 200, json: { status: "completed" } });
    }
    if (path === "/api/agents/agent-1/config" && method === "GET") {
      return route.fulfill({
        status: 200,
        json: {
          configured: true, version: 3, applied_version: 2, applied_at: "2027-01-02T14:00:00Z",
          updated_by: "admin", last_error: "scan_roots must contain at least one valid path",
          policy_version: "", scan_roots: ["/srv/app"], exclude_dirs: [".git"], include_extensions: ["rs"],
          scan_interval_seconds: 300, max_file_bytes: 2097152, max_binary_bytes: 16777216,
          network_targets: [], enable_binary_analysis: true, enable_runtime_discovery: false,
          enable_process_memory_scraping: false, enable_plugin_discovery: false, enable_active_tls_probing: false,
        },
      });
    }
    if (path === "/api/scan-config/schema") {
      return route.fulfill({
        status: 200,
        json: {
          defaults: { scan_interval_seconds: 900, max_file_bytes: 2097152, max_binary_bytes: 16777216 },
          limits: { scan_interval_seconds: { min: 10, max: 604800 }, scan_bytes: { min: 1024, max: 10737418240 } },
        },
      });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/migrations") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/sla/metrics") return route.fulfill({ status: 200, json: {} });
    if (path === "/api/llm/status") return route.fulfill({ status: 200, json: { enabled: false } });
    return route.fulfill({ status: 200, json: [] });
  });
}

test("Overview agent status card and crypto graph follow the selected locale", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-overview") !== null);

  await expect(page.getByRole("heading", { name: "Agent Status" })).toBeVisible();
  await expect(page.getByText("Current connectivity and scan activity for 1 agent.", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "View and search all agents" })).toBeVisible();
  const row = page.getByTestId("home-agent-agent-1");
  await expect(row.getByText("State", { exact: true })).toBeVisible();
  await expect(row.getByText("Last Connection", { exact: true })).toBeVisible();
  await expect(row.getByText("Last Scan Report", { exact: true })).toBeVisible();
  await expect(row.getByText("Current Work", { exact: true })).toBeVisible();
  await expect(row.getByText("2 open findings", { exact: true })).toBeVisible();
  await expect(row.getByText("1,234 files processed", { exact: true })).toBeVisible();
  await expect(row.getByRole("button", { name: "Rescan" })).toBeVisible();
  await expect(row.getByRole("button", { name: "Details" })).toBeVisible();
  await expect(row.getByRole("button", { name: "Configure" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Interactive Crypto Exposure Graph" })).toBeVisible();
  await expect(page.getByText("Click to highlight connections. Drag nodes to customize layout.", { exact: true })).toBeVisible();
  await expect(page.locator("#crypto-graph")).toHaveAttribute("aria-label", /Interactive cryptographic exposure graph/);
  await expect(page.locator("#crypto-graph").getByText("Critical", { exact: true })).toBeVisible();
  await expect(page.locator("#crypto-graph").getByText("Compliant", { exact: true })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByRole("heading", { name: "وضعیت عامل" })).toBeVisible();
  await expect(page.getByText("اتصال و فعالیت اسکن فعلی برای ۱ عامل.", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "مشاهده و جستجوی همه عامل‌ها" })).toBeVisible();
  await expect(row.getByText("وضعیت", { exact: true })).toBeVisible();
  await expect(row.getByText("آخرین اتصال", { exact: true })).toBeVisible();
  await expect(row.getByText("آخرین گزارش اسکن", { exact: true })).toBeVisible();
  await expect(row.getByText("کار فعلی", { exact: true })).toBeVisible();
  await expect(row.getByText("۲ یافته باز", { exact: true })).toBeVisible();
  await expect(row.getByText("۱٬۲۳۴ فایل پردازش شد", { exact: true })).toBeVisible();
  await expect(row.getByRole("button", { name: "اسکن مجدد" })).toBeVisible();
  await expect(row.getByRole("button", { name: "جزئیات" })).toBeVisible();
  await expect(row.getByRole("button", { name: "پیکربندی" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "گراف تعاملی قرارگیری رمزنگاری" })).toBeVisible();
  await expect(page.getByText("برای برجسته‌سازی اتصال‌ها کلیک کنید. برای سفارشی‌سازی چیدمان گره‌ها را بکشید.", { exact: true })).toBeVisible();
  await expect(page.locator("#crypto-graph")).toHaveAttribute("aria-label", /گراف تعاملی قرارگیری رمزنگاری/);
  const graph = page.locator("#crypto-graph");
  await expect(graph.getByText("بحرانی", { exact: true }).last()).toBeVisible();
  await expect(graph.getByText("منطبق", { exact: true })).toBeVisible();

  await row.getByRole("button", { name: "اسکن مجدد" }).click();
  await expect(row.getByText("اسکن کامل شد", { exact: true })).toBeVisible();

  await row.getByRole("button", { name: "پیکربندی" }).click();
  const faDialog = page.getByRole("dialog", { name: "پیکربندی finance-linux-01" });
  await expect(faDialog).toBeVisible();
  await expect(faDialog.getByTestId("agent-config-version")).toContainText("پیکربندی سرور: نسخه ۳");
  await expect(faDialog.getByTestId("agent-config-version")).toContainText("اعمال‌شده توسط عامل: نسخه ۲");
  await expect(faDialog.getByTestId("agent-config-version")).toContainText("در انتظار تأیید نسخه ۳");
  await expect(faDialog.getByTestId("agent-config-version")).toContainText("خطای عامل: scan_roots must contain at least one valid path");
  await expect(faDialog.getByRole("combobox", { name: /ارزیابی/ })).toBeVisible();
  await expect(faDialog.getByRole("spinbutton", { name: /بازه اسکن/ }).first()).toBeVisible();
  await expect(faDialog.getByRole("textbox", { name: /ریشه‌های اسکن/ })).toBeVisible();
  await expect(faDialog.getByRole("checkbox", { name: /تحلیل باینری/ })).toBeVisible();
  await expect(faDialog.getByRole("button", { name: "بازگشت به محلی" })).toBeVisible();
  await faDialog.getByRole("button", { name: "بازگردانی" }).click();
  await expect(faDialog.getByText("پیکربندی به آخرین مقادیر ذخیره‌شده بازگردانده شد.", { exact: true })).toBeVisible();
  await faDialog.getByRole("button", { name: "بستن پیکربندی" }).click();
  await expect(faDialog).toHaveCount(0);

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  await page.getByTestId("locale-select").selectOption("es");
  await expect(page.getByRole("heading", { name: "Estado de agentes" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Ver y buscar todos los agentes" })).toBeVisible();
  await expect(row.getByRole("button", { name: "Reescanear" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Gráfico interactivo de exposición criptográfica" })).toBeVisible();
  await expect(graph.getByText("Conforme", { exact: true })).toBeVisible();
  await row.getByRole("button", { name: "Configurar" }).click();
  const esDialog = page.getByRole("dialog", { name: "Configurar finance-linux-01" });
  await expect(esDialog).toBeVisible();
  await expect(esDialog.getByRole("button", { name: "Aplicar" })).toBeVisible();
  await expect(esDialog.getByRole("button", { name: "Cerrar", exact: true })).toBeVisible();
  await esDialog.getByRole("button", { name: "Cerrar configuración" }).click();

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByRole("heading", { name: "代理状态" })).toBeVisible();
  await expect(page.getByRole("button", { name: "查看并搜索所有代理" })).toBeVisible();
  await expect(row.getByRole("button", { name: "重新扫描" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "交互式密码暴露图谱" })).toBeVisible();
  await expect(page.locator("#crypto-graph")).toHaveAttribute("aria-label", /交互式密码暴露图谱/);
  await row.getByRole("button", { name: "配置" }).click();
  const zhDialog = page.getByRole("dialog", { name: "配置 finance-linux-01" });
  await expect(zhDialog).toBeVisible();
  await expect(zhDialog.getByRole("button", { name: "应用" })).toBeVisible();
  await expect(zhDialog.getByRole("button", { name: "回退到本地" })).toBeVisible();
  await zhDialog.getByRole("button", { name: "关闭配置" }).click();
});

test("Overview agent status empty state is localized", async ({ page }) => {
  await mockApi(page, true);
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-overview") !== null);
  await expect(page.getByText("No agents have registered with this server.", { exact: true })).toBeVisible();
  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.getByText("هیچ عاملی با این سرور ثبت‌نام نکرده است.", { exact: true })).toBeVisible();
});
