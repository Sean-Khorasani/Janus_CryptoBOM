import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

test("Data lifecycle panel and step-up form follow the selected locale", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-lifecycle");
    localStorage.setItem("janus_role", "admin");
  });
  let legalHold = false;
  let tenantStatus = "active";
  const retentionPosts: Array<Record<string, unknown>> = [];
  const retention = { retention_days: 90, auto_purge: true };
  const tenants = [{ tenant_id: "default", name: "Default", status: "active" }];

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
    if (path === "/api/admin/release-check") return route.fulfill({ status: 200, json: { release_ready: true, checks: [] } });
    if (path === "/api/admin/onboarding-status") {
      return route.fulfill({ status: 200, json: { tenant_id: "default", ready: true, completed: 1, total: 1, steps: [] } });
    }
    if (path === "/api/admin/security-health") return route.fulfill({ status: 200, json: { status: "ok", checks: [], warnings: [], rotation_guide: [] } });
    if (path === "/api/admin/tenant-key" && method === "GET") {
      return route.fulfill({ status: 200, json: { tenant_id: "default", active_key_id: "key-1", key_count: 1, keys: [] } });
    }
    if (path === "/api/admin/tenant-memberships" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    }
    if (path === "/api/admin/oidc-config" && method === "GET") return route.fulfill({ status: 404, json: { error: "not configured" } });
    if (path === "/api/retention") {
      if (method === "GET") return route.fulfill({ status: 200, json: retention });
      if (method === "POST") {
        const body = request.postDataJSON() as Record<string, unknown>;
        retentionPosts.push(body);
        retention.retention_days = Number(body.retention_days) || 90;
        retention.auto_purge = Boolean(body.auto_purge);
        return route.fulfill({ status: 200, json: { status: "ok", purged_records: body.trigger_purge ? 4 : 0 } });
      }
    }
    if (path === "/api/tenant/settings") {
      return route.fulfill({
        status: 200,
        json: {
          tenant_id: "default",
          display_name: "Default",
          primary_color: "#11845b",
          support_email: "",
          support_url: "",
          max_api_tokens: 0,
          max_local_users: 0,
          legal_hold: legalHold,
          legal_hold_reason: legalHold ? "litigation hold 2027-01" : "",
          consent_llm_processing: true,
          consent_binary_analysis: true,
          consent_memory_scraping: true,
        },
      });
    }
    if (path === "/api/tenants") {
      tenants[0].status = tenantStatus;
      return route.fulfill({ status: 200, json: tenants });
    }
    if (path === "/api/auth/step-up" && method === "POST") {
      return route.fulfill({ status: 200, json: { step_up_token: "su_test-token", expires_at: "2027-01-01T00:15:00Z", ttl_seconds: 300 } });
    }
    if (path === "/api/tenant/archive" && method === "POST") {
      if (request.headers()["x-janus-step-up"] !== "su_test-token") {
        return route.fulfill({ status: 403, json: { error: "step-up authentication required", code: "step_up_required" } });
      }
      tenantStatus = "archived";
      return route.fulfill({ status: 200, json: { tenant_id: "default", name: "Default", status: "archived" } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.locator("#tab-admin").click();

  await expect(page.getByRole("heading", { name: "Data lifecycle, retention and backup" })).toBeVisible();
  await expect(page.getByText("No legal hold")).toBeVisible();

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByRole("heading", { name: "چرخه عمر داده، نگهداری و پشتیبان‌گیری" })).toBeVisible();
  await expect(page.getByText("سیاست نگهداری مستأجر، پاک‌سازی دستی، نمایش نگهداری قانونی، برون‌بری DSAR و بایگانی/بازیابی برای default.")).toBeVisible();
  await expect(page.getByText("بدون نگهداری قانونی")).toBeVisible();
  await expect(page.getByLabel("روزهای نگهداری")).toHaveValue("90");
  await expect(page.getByLabel("پاک‌سازی خودکار نگهداری")).toBeChecked();
  await expect(page.getByRole("button", { name: "ذخیره نگهداری" })).toBeVisible();
  await expect(page.getByRole("button", { name: "پاک‌سازی فوری داده‌های منقضی" })).toBeVisible();
  await expect(page.getByText("چرخه عمر مستأجر (وضعیت: active)")).toBeVisible();
  await expect(page.getByRole("button", { name: "برون‌بری داده مستأجر (DSAR)" })).toBeVisible();
  await expect(page.getByRole("button", { name: "دانلود سابقه ROPA" })).toBeVisible();
  await expect(page.getByRole("button", { name: "دانلود بسته حسابرسی" })).toBeVisible();
  await expect(page.getByText("پشتیبان‌گیری و بازیابی PostgreSQL")).toBeVisible();

  await page.getByLabel("روزهای نگهداری").fill("30");
  await page.getByLabel("پاک‌سازی خودکار نگهداری").uncheck();
  await page.getByRole("button", { name: "ذخیره نگهداری" }).click();
  await expect(page.getByText("سیاست نگهداری ذخیره شد (۳۰ روز، پاک‌سازی خودکار خاموش)")).toBeVisible();
  expect(retentionPosts[0]).toMatchObject({ retention_days: 30, auto_purge: false });

  await page.getByRole("button", { name: "پاک‌سازی فوری داده‌های منقضی" }).click();
  await expect(page.getByText("این عملیات تله‌متری، پیشرفت و تشخیص‌های منقضی را برای مستأجر default به‌طور دائمی حذف می‌کند. گزارش‌های حسابرسی نگه داشته می‌شوند.")).toBeVisible();
  await expect(page.getByRole("button", { name: "لغو" })).toBeVisible();
  await page.getByRole("button", { name: "تأیید پاک‌سازی برای default" }).click();
  await expect(page.getByText("۴ رکورد منقضی برای مستأجر default پاک شد")).toBeVisible();
  expect(retentionPosts[1]).toMatchObject({ retention_days: 30, auto_purge: false, trigger_purge: true });

  legalHold = true;
  await page.getByRole("button", { name: "تازه‌سازی", exact: true }).click();
  await expect(page.getByText("نگهداری قانونی فعال است")).toBeVisible();
  await expect(page.getByText(/دلیل: litigation hold 2027-01/)).toBeVisible();
  await expect(page.getByText("پاک‌سازی در زمان فعال بودن نگهداری قانونی غیرفعال است.")).toBeVisible();
  await expect(page.getByRole("button", { name: "پاک‌سازی فوری داده‌های منقضی" })).toBeDisabled();

  await page.getByRole("button", { name: "بایگانی مستأجر" }).click();
  await expect(page.getByText("برای تأیید بایگانی مستأجر، default را تایپ کنید. مستأجرهای بایگانی‌شده تا زمان بازیابی از API/ورود مسدود هستند؛ برون‌بری DSAR مجاز باقی می‌ماند.")).toBeVisible();
  await page.getByLabel("تأیید شناسه مستأجر").fill("default");
  await page.getByRole("button", { name: "تأیید بایگانی" }).click();
  await expect(page.getByRole("form", { name: "احراز هویت گام‌افزوده" })).toBeVisible();
  await expect(page.getByText("احراز هویت گام‌افزوده لازم است")).toBeVisible();
  await page.getByLabel("گذرواژه احراز هویت گام‌افزوده").fill("long-password-123");
  await page.getByLabel("کد احرازکننده گام‌افزوده").fill("123456");
  await page.getByRole("button", { name: "تأیید احراز هویت گام‌افزوده" }).click();
  await expect(page.getByText("مستأجر default بایگانی شد")).toBeVisible();
  await expect(page.getByText("چرخه عمر مستأجر (وضعیت: archived)")).toBeVisible();
  await expect(page.getByRole("button", { name: "بازیابی مستأجر" })).toBeVisible();

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  await page.getByTestId("locale-select").selectOption("es");
  await expect(page.getByRole("heading", { name: "Ciclo de vida de datos, retención y copia de seguridad" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Guardar retención" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Restaurar inquilino" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByRole("heading", { name: "数据生命周期、保留与备份" })).toBeVisible();
  await expect(page.getByRole("button", { name: "保存保留策略" })).toBeVisible();
  await expect(page.getByRole("button", { name: "恢复租户" })).toBeVisible();
});
