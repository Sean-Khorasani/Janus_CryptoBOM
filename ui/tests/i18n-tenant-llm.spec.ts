import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const baseConfig = {
  tenant_id: "default",
  enabled: false,
  capability_mode: "disabled",
  base_url: "https://api.openai.com/v1",
  model_analysis: "gpt-4o-mini",
  model_remediation: "gpt-4o",
  max_requests_per_minute: 0,
  max_tokens_per_request: 0,
  max_tokens_per_day: 0,
  max_tokens_per_user_per_day: 0,
  input_cost_per_million_usd: 0,
  output_cost_per_million_usd: 0,
  max_cost_usd_per_day: 0,
  max_cost_usd_per_user_per_day: 0,
  air_gapped: false,
  provider_region: "",
  timeout_seconds: 30,
  api_key_configured: false,
  config_source: "env",
  updated_by: "",
};

async function mockApis(page: import("@playwright/test").Page) {
  let config = { ...baseConfig };
  await page.route("**/api/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const method = request.method();
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/tenant/settings") {
      return route.fulfill({
        status: 200,
        json: {
          tenant_id: "default",
          display_name: "",
          primary_color: "#11845b",
          support_email: "",
          support_url: "",
          max_api_tokens: 0,
          max_local_users: 0,
          legal_hold: false,
          legal_hold_reason: "",
          consent_llm_processing: true,
          consent_binary_analysis: true,
          consent_memory_scraping: true,
        },
      });
    }
    if (path === "/api/tenant/llm-config" && method === "GET") return route.fulfill({ status: 200, json: config });
    if (path === "/api/tenant/llm-config" && method === "PUT") {
      const body = request.postDataJSON() as Record<string, unknown>;
      config = {
        ...config,
        enabled: Boolean(body.enabled),
        capability_mode: String(body.capability_mode || "disabled"),
        base_url: String(body.base_url || ""),
        model_analysis: String(body.model_analysis || ""),
        model_remediation: String(body.model_remediation || ""),
        max_requests_per_minute: Number(body.max_requests_per_minute || 0),
        max_tokens_per_request: Number(body.max_tokens_per_request || 0),
        max_tokens_per_day: Number(body.max_tokens_per_day || 0),
        max_tokens_per_user_per_day: Number(body.max_tokens_per_user_per_day || 0),
        input_cost_per_million_usd: Number(body.input_cost_per_million_usd || 0),
        output_cost_per_million_usd: Number(body.output_cost_per_million_usd || 0),
        max_cost_usd_per_day: Number(body.max_cost_usd_per_day || 0),
        max_cost_usd_per_user_per_day: Number(body.max_cost_usd_per_user_per_day || 0),
        air_gapped: Boolean(body.air_gapped),
        provider_region: String(body.provider_region || ""),
        timeout_seconds: Number(body.timeout_seconds || 30),
        api_key_configured: config.api_key_configured || Boolean(body.api_key),
        config_source: "tenant",
        updated_by: "admin",
      };
      return route.fulfill({ status: 200, json: config });
    }
    if (path === "/api/tenant/llm-config" && method === "DELETE") {
      config = { ...baseConfig };
      return route.fulfill({ status: 200, json: { status: "deleted", tenant: "default", config_source: "env" } });
    }
    if (path === "/api/tenant/update-policy") return route.fulfill({ status: 200, json: { tenant_id: "default", channel: "stable", rollout_percent: 100, paused: false } });
    if (path === "/api/fleet/groups") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/fleet/config") return route.fulfill({ status: 200, json: { exclude_dirs: "", min_key_size: 2048, scan_schedule: "daily" } });
    if (path === "/api/retention") return route.fulfill({ status: 200, json: { retention_days: 90, auto_purge: true } });
    return route.fulfill({ status: 200, json: [] });
  });
}

test("Tenant LLM configuration panel follows the selected locale", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-llm");
    localStorage.setItem("janus_role", "admin");
  });
  await mockApis(page);
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.locator("#tab-fleet").click();

  await expect(page.getByRole("heading", { name: "Tenant LLM Configuration" })).toBeVisible();
  await expect(page.getByText("Server env", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Tenant LLM base URL")).toHaveValue("https://api.openai.com/v1");
  await expect(page.getByText("API key: not configured")).toBeVisible();

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByRole("heading", { name: "پیکربندی LLM مستأجر" })).toBeVisible();
  await expect(page.getByText("محیط سرور", { exact: true })).toBeVisible();
  await expect(page.getByText("کلید API: پیکربندی‌نشده")).toBeVisible();
  await expect(page.getByLabel("فعال‌سازی LLM مستأجر")).not.toBeChecked();
  await expect(page.getByLabel("ارائه‌دهنده LLM جداشده از شبکه")).not.toBeChecked();
  await expect(page.getByLabel("حالت قابلیت LLM مستأجر")).toHaveValue("disabled");
  await expect(page.getByLabel("نشانی پایه LLM مستأجر")).toHaveValue("https://api.openai.com/v1");
  await expect(page.getByLabel("کلید API برای LLM مستأجر", { exact: true })).toBeVisible();
  await expect(page.getByLabel("منطقه ارائه‌دهنده LLM مستأجر")).toBeVisible();
  await expect(page.getByLabel("مدل تحلیل مستأجر")).toHaveValue("gpt-4o-mini");
  await expect(page.getByLabel("مدل اصلاح مستأجر")).toHaveValue("gpt-4o");
  await expect(page.getByRole("button", { name: "ذخیره پیکربندی LLM" })).toBeVisible();
  await expect(page.getByRole("button", { name: "حذف بازنویسی" })).toBeVisible();

  await page.getByLabel("فعال‌سازی LLM مستأجر").check();
  await page.getByLabel("حالت قابلیت LLM مستأجر").selectOption("analysis_only");
  await expect(page.getByLabel("حالت قابلیت LLM مستأجر").locator("option", { hasText: "فقط تحلیل" })).toHaveCount(1);
  await page.getByLabel("نشانی پایه LLM مستأجر").fill("https://provider.example/v1");
  await page.getByLabel("کلید API برای LLM مستأجر", { exact: true }).fill("sk-tenant-secret");
  await page.getByLabel("منطقه ارائه‌دهنده LLM مستأجر").fill("eu-central-1");
  await page.getByLabel("مدل تحلیل مستأجر").fill("tenant-analysis");
  await page.getByLabel("مدل اصلاح مستأجر").fill("tenant-remediation");
  await page.getByLabel("حداکثر درخواست در دقیقه LLM مستأجر").fill("25");
  await page.getByLabel("حداکثر توکن در هر درخواست LLM مستأجر").fill("700");
  await page.getByLabel("حداکثر توکن در روز LLM مستأجر").fill("50000");
  await page.getByLabel("حداکثر توکن در روز هر کاربر LLM مستأجر").fill("10000");
  await page.getByLabel("هزینه ورودی LLM مستأجر به ازای هر میلیون USD").fill("1.50");
  await page.getByLabel("هزینه خروجی LLM مستأجر به ازای هر میلیون USD").fill("6.00");
  await page.getByLabel("حداکثر هزینه روزانه USD LLM مستأجر").fill("25");
  await page.getByLabel("حداکثر هزینه روزانه هر کاربر USD LLM مستأجر").fill("4.5");
  await page.getByLabel("ارائه‌دهنده LLM جداشده از شبکه").check();
  await page.getByLabel("ثانیه‌های مهلت LLM مستأجر").fill("40");
  await page.getByRole("button", { name: "ذخیره پیکربندی LLM" }).click();
  await expect(page.getByText("پیکربندی LLM مستأجر ذخیره شد")).toBeVisible();
  await expect(page.getByText("بازنویسی مستأجر", { exact: true })).toBeVisible();
  await expect(page.getByText("کلید API: پیکربندی‌شده (مخفی)")).toBeVisible();
  await expect(page.getByText("به‌روزرسانی توسط admin")).toBeVisible();
  await expect(page.getByLabel("کلید API برای LLM مستأجر", { exact: true })).toHaveValue("");
  await expect(page.getByLabel("ارائه‌دهنده LLM جداشده از شبکه")).toBeChecked();

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  await page.getByRole("button", { name: "حذف بازنویسی" }).click();
  await expect(page.getByText("بازنویسی LLM مستأجر حذف شد (استفاده از پیکربندی متغیرهای محیطی سرور)")).toBeVisible();
  await expect(page.getByText("محیط سرور", { exact: true })).toBeVisible();
  await expect(page.getByText("کلید API: پیکربندی‌نشده")).toBeVisible();

  await page.getByTestId("locale-select").selectOption("es");
  await expect(page.getByRole("heading", { name: "Configuración LLM del inquilino" })).toBeVisible();
  await expect(page.getByLabel("URL base LLM del inquilino")).toBeVisible();
  await expect(page.getByRole("button", { name: "Guardar configuración LLM" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Eliminar anulación" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByRole("heading", { name: "租户 LLM 配置" })).toBeVisible();
  await expect(page.getByLabel("租户 LLM 基础 URL")).toBeVisible();
  await expect(page.getByRole("button", { name: "保存 LLM 配置" })).toBeVisible();
  await expect(page.getByRole("button", { name: "移除覆盖" })).toBeVisible();
});

test("Non-admin tenant LLM notice follows the locale", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "viewer-llm");
    localStorage.setItem("janus_role", "viewer");
  });
  await mockApis(page);
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.locator("#tab-fleet").click();
  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByText("更改租户 LLM 配置需要管理员角色。")).toBeVisible();
  await expect(page.getByLabel("启用租户 LLM")).toBeDisabled();
  await expect(page.getByRole("button", { name: "保存 LLM 配置" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "移除覆盖" })).toHaveCount(0);
});
