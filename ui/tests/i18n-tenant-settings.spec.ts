import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const baseSettings = {
  tenant_id: "default",
  display_name: "Acme SOC",
  primary_color: "#2f6fed",
  support_email: "soc@acme.example",
  support_url: "https://support.acme.example",
  max_api_tokens: 5,
  max_local_users: 10,
  api_rate_limit_per_minute: 60,
  legal_hold: false,
  legal_hold_reason: "",
  data_region: "eu-central-1",
  consent_llm_processing: true,
  consent_binary_analysis: true,
  consent_memory_scraping: true,
  updated_by: "admin",
};

async function mockApis(page: import("@playwright/test").Page, onPut?: (body: Record<string, unknown>) => { status: number; json: unknown }) {
  let settings = { ...baseSettings };
  await page.route("**/api/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/tenant/settings" && request.method() === "GET") return route.fulfill({ status: 200, json: settings });
    if (path === "/api/tenant/settings" && request.method() === "PUT") {
      const body = request.postDataJSON() as Record<string, unknown>;
      if (onPut) {
        const custom = onPut(body);
        return route.fulfill({ status: custom.status, json: custom.json });
      }
      settings = { ...settings, ...(body as typeof settings), updated_by: "admin" };
      return route.fulfill({ status: 200, json: settings });
    }
    if (path === "/api/tenant/update-policy") {
      return route.fulfill({ status: 200, json: { tenant_id: "default", channel: "stable", rollout_percent: 100, paused: false } });
    }
    if (path === "/api/fleet/config") return route.fulfill({ status: 200, json: { exclude_dirs: "", min_key_size: 2048, scan_schedule: "daily" } });
    if (path === "/api/retention") return route.fulfill({ status: 200, json: { retention_days: 90, auto_purge: true } });
    return route.fulfill({ status: 200, json: [] });
  });
}

test("Tenant Settings panel follows the selected locale", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-settings");
    localStorage.setItem("janus_role", "admin");
  });
  await mockApis(page, body => {
    if (body.display_name === "bad") return { status: 400, json: { error: "boom" } };
    return { status: 200, json: { ...baseSettings, ...body, updated_by: "admin" } };
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.locator("#tab-fleet").click();

  await expect(page.getByRole("heading", { name: "Tenant Settings" })).toBeVisible();
  await expect(page.getByText("Last updated by admin")).toBeVisible();
  await expect(page.getByText("Tenant branding, support contacts, quota limits and legal hold controls.")).toBeVisible();
  await expect(page.getByLabel("Display name")).toHaveValue("Acme SOC");
  await expect(page.getByLabel("Primary color")).toHaveValue("#2f6fed");
  await expect(page.getByLabel("Support email")).toHaveValue("soc@acme.example");
  await expect(page.getByLabel("Support URL")).toHaveValue("https://support.acme.example");
  await expect(page.getByLabel("Max API tokens", { exact: true })).toHaveValue("5");
  await expect(page.getByLabel("Max local users", { exact: true })).toHaveValue("10");
  await expect(page.getByLabel("API rate limit per minute")).toHaveValue("60");
  await expect(page.getByLabel("Data region")).toHaveValue("eu-central-1");
  await expect(page.getByLabel("Allow LLM evidence processing")).toBeChecked();
  await expect(page.getByLabel("Allow binary analysis")).toBeChecked();
  await expect(page.getByLabel("Allow process-memory scraping")).toBeChecked();
  await expect(page.getByLabel("Legal hold", { exact: true })).not.toBeChecked();
  await expect(page.getByLabel("Legal hold reason")).toBeDisabled();
  await expect(page.getByRole("button", { name: "Save tenant settings" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByRole("heading", { name: "تنظیمات مستأجر" })).toBeVisible();
  await expect(page.getByText("آخرین به‌روزرسانی توسط admin")).toBeVisible();
  await expect(page.getByText("برندسازی مستأجر، مخاطبان پشتیبانی، محدودیت‌های سهمیه و کنترل‌های نگهداری قانونی.")).toBeVisible();
  await expect(page.getByLabel("نام نمایشی")).toHaveValue("Acme SOC");
  await expect(page.getByLabel("رنگ اصلی")).toHaveValue("#2f6fed");
  await expect(page.getByLabel("ایمیل پشتیبانی")).toHaveValue("soc@acme.example");
  await expect(page.getByLabel("نشانی پشتیبانی")).toHaveValue("https://support.acme.example");
  await expect(page.getByLabel("حداکثر توکن‌های API", { exact: true })).toHaveValue("5");
  await expect(page.getByLabel("حداکثر کاربران محلی", { exact: true })).toHaveValue("10");
  await expect(page.getByLabel("محدودیت نرخ API در دقیقه")).toHaveValue("60");
  await expect(page.getByLabel("منطقه داده")).toHaveValue("eu-central-1");
  await expect(page.getByLabel("اجازه پردازش شواهد توسط LLM")).toBeChecked();
  await expect(page.getByLabel("اجازه تحلیل باینری")).toBeChecked();
  await expect(page.getByLabel("اجازه استخراج حافظه فرایند")).toBeChecked();
  await expect(page.getByLabel("اعمال پنجره‌های نگهداری")).not.toBeChecked();
  await expect(page.getByLabel("الزام بلیت تغییر ITSM")).not.toBeChecked();
  await expect(page.getByLabel("نگهداری قانونی", { exact: true })).not.toBeChecked();
  await expect(page.getByLabel("دلیل نگهداری قانونی")).toBeDisabled();
  await expect(page.getByPlaceholder("در صورت فعال بودن نگهداری قانونی الزامی است")).toBeVisible();
  await expect(page.getByRole("button", { name: "ذخیره تنظیمات مستأجر" })).toBeVisible();

  await page.getByRole("button", { name: "ذخیره تنظیمات مستأجر" }).click();
  await expect(page.getByText("تنظیمات مستأجر ذخیره شد", { exact: true })).toBeVisible();

  await page.getByLabel("نام نمایشی").fill("bad");
  await page.getByRole("button", { name: "ذخیره تنظیمات مستأجر" }).click();
  await expect(page.getByText("ذخیره ناموفق بود: boom", { exact: true })).toBeVisible();

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  await page.getByTestId("locale-select").selectOption("es");
  await expect(page.getByRole("heading", { name: "Configuración del inquilino" })).toBeVisible();
  await expect(page.getByLabel("Nombre visible")).toBeVisible();
  await expect(page.getByLabel("Región de datos")).toBeVisible();
  await expect(page.getByRole("button", { name: "Guardar configuración del inquilino" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByRole("heading", { name: "租户设置" })).toBeVisible();
  await expect(page.getByLabel("显示名称")).toBeVisible();
  await expect(page.getByLabel("数据区域")).toBeVisible();
  await expect(page.getByRole("button", { name: "保存租户设置" })).toBeVisible();
});

test("Non-admin Tenant Settings notice follows the locale", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "viewer-settings");
    localStorage.setItem("janus_role", "viewer");
  });
  await mockApis(page);
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.locator("#tab-fleet").click();
  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByRole("heading", { name: "租户设置" })).toBeVisible();
  await expect(page.getByText("更改租户设置需要管理员角色。")).toBeVisible();
  await expect(page.getByLabel("显示名称")).toBeDisabled();
  await expect(page.getByRole("button", { name: "保存租户设置" })).toBeDisabled();
});
