import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const definitions = [
  { key: "llm_analysis", title: "LLM analysis", description: "AI-assisted finding analysis, remediation suggestions and the LLM proxy." },
  { key: "scheduled_reports", title: "Scheduled reports", description: "Create, update and run scheduled webhook report deliveries." },
];

test("Settings & Admin governance, demo and security health panels follow the selected locale", async ({ page }) => {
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
    if (path === "/api/admin/onboarding-status") {
      return route.fulfill({ status: 200, json: { tenant_id: "default", ready: true, completed: 6, total: 6, steps: [] } });
    }
    if (path === "/api/admin/oidc-config") return route.fulfill({ status: 404, json: { error: "not configured" } });
    if (path === "/api/tenant/feature-flags") {
      return route.fulfill({
        status: 200,
        json: { tenant_id: "default", flags: { llm_analysis: true, scheduled_reports: true }, available: definitions, updated_by: "admin", updated_at: "2027-01-01T00:00:00Z" },
      });
    }
    if (path === "/api/admin/demo-data" && method === "POST") {
      return route.fulfill({ status: 201, json: { status: "seeded", host_uuid: "janus-demo-1", findings: 3, components: 2 } });
    }
    if (path === "/api/admin/security-health") {
      return route.fulfill({
        status: 200,
        json: {
          status: "attention",
          checks: [
            { key: "command_signing_key", label: "Command signing key", status: "ok", configured: true, detail: "Configured" },
            { key: "jwt_secret", label: "JWT session secret", status: "warning", configured: true, detail: "Uses fallback key" },
          ],
          warnings: ["JWT session secret falls back to JANUS_COMMAND_SIGNING_KEY"],
          rotation_guide: [{ key: "jwt_secret", environment: "JANUS_JWT_SECRET", notes: "Rotating invalidates dashboard sessions." }],
        },
      });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.locator("#tab-admin").click();

  await expect(page.getByRole("heading", { name: "Tenant feature flags" })).toBeVisible();
  await expect(page.getByText("Last updated by admin")).toBeVisible();
  await expect(page.getByRole("button", { name: "Refresh feature flags" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Save feature flags" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Demo and sample data" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Seed sample data" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Security & secret rotation health" })).toBeVisible();
  await expect(page.getByText("Attention required")).toBeVisible();
  await expect(page.getByRole("button", { name: "Refresh security health" })).toBeVisible();
  await expect(page.getByRole("table", { name: "Security configuration checks" })).toBeVisible();
  await expect(page.getByRole("table", { name: "Secret rotation guide" })).toBeVisible();
  await expect(page.getByText("Configuration warnings")).toBeVisible();

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByRole("heading", { name: "پرچم‌های ویژگی مستأجر" })).toBeVisible();
  await expect(page.getByText("آخرین به‌روزرسانی توسط admin")).toBeVisible();
  await expect(page.getByRole("button", { name: "تازه‌سازی پرچم‌های ویژگی" })).toBeVisible();
  await expect(page.getByRole("button", { name: "ذخیره پرچم‌های ویژگی" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "داده نمایشی و نمونه" })).toBeVisible();
  await page.getByRole("button", { name: "ایجاد داده نمونه" }).click();
  await expect(page.getByText(/داده نمونه ایجاد شد: ۳ یافته، ۲ مؤلفه روی janus-demo-1/)).toBeVisible();
  await expect(page.getByRole("heading", { name: "سلامت امنیت و چرخش رمز" })).toBeVisible();
  await expect(page.getByText("نیازمند توجه")).toBeVisible();
  await expect(page.getByRole("button", { name: "تازه‌سازی سلامت امنیتی" })).toBeVisible();
  await expect(page.getByRole("table", { name: "بررسی‌های پیکربندی امنیتی" })).toBeVisible();
  await expect(page.getByRole("table", { name: "راهنمای چرخش رمز" })).toBeVisible();
  await expect(page.getByText("هشدارهای پیکربندی")).toBeVisible();
  await expect(page.getByRole("table", { name: "بررسی‌های پیکربندی امنیتی" }).getByText("هشدار", { exact: true })).toBeVisible();

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  await page.getByTestId("locale-select").selectOption("es");
  await expect(page.getByRole("heading", { name: "Indicadores de características del inquilino" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Datos de demostración y muestra" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Salud de seguridad y rotación de secretos" })).toBeVisible();
  await expect(page.getByText("Requiere atención")).toBeVisible();
  await expect(page.getByRole("button", { name: "Crear datos de muestra" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByRole("heading", { name: "租户功能标志" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "演示与示例数据" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "安全与密钥轮换健康" })).toBeVisible();
  await expect(page.getByText("需要关注")).toBeVisible();
  await expect(page.getByRole("button", { name: "生成示例数据" })).toBeVisible();
});
