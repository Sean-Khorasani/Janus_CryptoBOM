import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const onboarding = {
  tenant_id: "default",
  ready: false,
  completed: 2,
  total: 6,
  steps: [
    { id: "database", title: "Database reachable", status: "complete", detail: "PostgreSQL is reachable and migrations are applied.", action: "#admin-system-heading" },
    { id: "secrets", title: "Secret configuration", status: "attention", detail: "Review security health.", action: "#admin-security-health-heading" },
    { id: "identity", title: "Single sign-on", status: "optional", optional: true, detail: "Configure OIDC SSO if required.", action: "#admin-oidc-heading" },
    { id: "agents", title: "Agent enrolled", status: "pending", detail: "No managed agents registered yet." },
  ],
};

test("Admin setup checklist and tenant data keys follow the selected locale", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-keys");
    localStorage.setItem("janus_role", "admin");
  });
  let rotated = 0;
  const keys = [
    { tenant_id: "default", key_id: "key-active-1", status: "active", created_by: "admin-keys", created_at: "2027-01-01T00:00:00Z" },
    { tenant_id: "default", key_id: "key-retired-0", status: "retired", created_by: "admin-old", created_at: "2026-12-01T00:00:00Z", retired_at: "2027-01-01T00:00:00Z" },
  ];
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
    if (path === "/api/admin/onboarding-status") return route.fulfill({ status: 200, json: onboarding });
    if (path === "/api/admin/security-health") return route.fulfill({ status: 200, json: { status: "ok", checks: [], warnings: [], rotation_guide: [] } });
    if (path === "/api/admin/oidc-config") return route.fulfill({ status: 404, json: { error: "not configured" } });
    if (path === "/api/admin/tenant-key" && method === "GET") {
      const active = keys.find(k => k.status === "active");
      return route.fulfill({
        status: 200,
        json: {
          tenant_id: "default",
          active_key_id: active?.key_id || "",
          active_key_created_at: active?.created_at || "",
          key_count: keys.length,
          ciphertext_formats: ["v2-envelope-dek"],
          keys,
        },
      });
    }
    if (path === "/api/admin/tenant-key/rotate" && method === "POST") {
      rotated++;
      const newKeyId = `key-active-${rotated + 1}`;
      for (const key of keys) {
        if (key.status === "active") key.status = "retired";
      }
      keys.unshift({ tenant_id: "default", key_id: newKeyId, status: "active", created_by: "admin-keys", created_at: "2027-01-02T00:00:00Z" });
      return route.fulfill({
        status: 200,
        json: { tenant_id: "default", rotated: true, active_key_id: newKeyId, previous_key_id: "key-active-1" },
      });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.locator("#tab-admin").click();

  await expect(page.getByRole("heading", { name: "Guided setup checklist" })).toBeVisible();
  await expect(page.getByText("2 of 6 checklist steps complete for tenant default.")).toBeVisible();
  await expect(page.getByText("Setup in progress")).toBeVisible();
  await expect(page.getByRole("button", { name: "Refresh setup checklist" })).toBeVisible();
  await expect(page.getByRole("list", { name: "Setup checklist steps" })).toContainText("Pending");
  await expect(page.getByRole("link", { name: "Go to Secret configuration section" })).toBeVisible();
  const keyPanel = page.getByTestId("tenant-data-key-panel");
  await expect(keyPanel.getByRole("heading", { name: "Tenant Data Encryption Keys" })).toBeVisible();
  await expect(keyPanel.getByRole("button", { name: "Refresh keys" })).toBeVisible();
  await expect(keyPanel.getByText("Active key:")).toBeVisible();
  await expect(keyPanel.getByText("Keys: 2")).toBeVisible();
  await expect(keyPanel.getByRole("button", { name: "Rotate data key" })).toBeVisible();
  await expect(keyPanel.getByRole("table", { name: "Tenant data keys" })).toContainText("retired");

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByRole("heading", { name: "چک‌لیست راه‌اندازی هدایت‌شده" })).toBeVisible();
  await expect(page.getByText("۲ از ۶ مرحله چک‌لیست برای مستأجر default کامل شده است.")).toBeVisible();
  await expect(page.getByText("راه‌اندازی در حال انجام")).toBeVisible();
  await expect(page.getByRole("button", { name: "تازه‌سازی چک‌لیست راه‌اندازی" })).toBeVisible();
  await expect(page.getByRole("list", { name: "مراحل چک‌لیست راه‌اندازی" })).toContainText("در انتظار");
  await expect(page.getByText("نیازمند توجه", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "رفتن به بخش Secret configuration" })).toBeVisible();
  await expect(keyPanel.getByRole("heading", { name: "کلیدهای رمزنگاری داده مستأجر" })).toBeVisible();
  await expect(keyPanel.getByRole("button", { name: "تازه‌سازی کلیدها" })).toBeVisible();
  await expect(keyPanel.getByText("کلید فعال:")).toBeVisible();
  await expect(keyPanel.getByText("کلیدها: ۲")).toBeVisible();
  await expect(keyPanel.getByRole("table", { name: "کلیدهای داده مستأجر" })).toContainText("بازنشسته");
  await keyPanel.getByRole("button", { name: "چرخش کلید داده" }).click();
  await expect(page.getByRole("alertdialog", { name: "تأیید چرخش کلید داده مستأجر" })).toBeVisible();
  await expect(page.getByRole("button", { name: "لغو" })).toBeVisible();
  await page.getByRole("button", { name: "تأیید چرخش" }).click();
  await expect(keyPanel.getByRole("status")).toContainText("کلید داده مستأجر چرخانده شد. کلید فعال جدید: key-active-2.");
  await expect(keyPanel.getByRole("status")).toContainText("کلید قبلی key-active-1");
  await expect(page.getByTestId("tenant-data-key-active")).toHaveText("key-active-2");

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  await page.getByTestId("locale-select").selectOption("es");
  await expect(page.getByRole("heading", { name: "Lista de configuración guiada" })).toBeVisible();
  await expect(page.getByText("Configuración en curso")).toBeVisible();
  await expect(keyPanel.getByRole("heading", { name: "Claves de cifrado de datos del inquilino" })).toBeVisible();
  await expect(keyPanel.getByRole("button", { name: "Rotar clave de datos" })).toBeVisible();
  await expect(keyPanel.getByRole("table", { name: "Claves de datos del inquilino" })).toContainText("retirada");

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByRole("heading", { name: "引导设置检查清单" })).toBeVisible();
  await expect(page.getByText("设置进行中")).toBeVisible();
  await expect(keyPanel.getByRole("heading", { name: "租户数据加密密钥" })).toBeVisible();
  await expect(keyPanel.getByRole("button", { name: "轮换数据密钥" })).toBeVisible();
  await expect(keyPanel.getByRole("table", { name: "租户数据密钥" })).toContainText("已退役");
});

test("Non-admin tenant data key notice follows the locale", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "viewer-keys");
    localStorage.setItem("janus_role", "viewer");
  });
  await page.route("**/api/**", route => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/admin/release-check") return route.fulfill({ status: 200, json: { release_ready: true, checks: [] } });
    if (path === "/api/admin/onboarding-status") return route.fulfill({ status: 200, json: { ...onboarding, ready: true, completed: 6 } });
    if (path === "/api/admin/security-health") return route.fulfill({ status: 200, json: { status: "ok", checks: [], warnings: [], rotation_guide: [] } });
    if (path === "/api/admin/oidc-config") return route.fulfill({ status: 404, json: { error: "not configured" } });
    return route.fulfill({ status: 200, json: [] });
  });
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.locator("#tab-admin").click();
  await page.getByTestId("locale-select").selectOption("zh");
  const keyPanel = page.getByTestId("tenant-data-key-panel");
  await expect(keyPanel).toContainText("查看或轮换租户信封数据密钥需要管理员角色。");
  await expect(keyPanel.getByRole("button", { name: "轮换数据密钥" })).toHaveCount(0);
  await expect(keyPanel.getByRole("table")).toHaveCount(0);
});
