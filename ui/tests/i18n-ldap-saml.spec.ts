import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

test("LDAP/AD and SAML SSO admin panels follow the selected locale", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-directories");
    localStorage.setItem("janus_role", "admin");
  });
  let ldapConfig: Record<string, unknown> = { configured: false, enabled: false };
  let samlConfig: Record<string, unknown> | null = null;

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
    if (path === "/api/admin/ldap/sync" && method === "POST") {
      ldapConfig = {
        ...ldapConfig,
        last_sync_at: "2027-01-01T09:00:00Z",
        last_sync_status: "synced",
        last_sync_seen: 3,
        last_sync_created: 1,
        last_sync_updated: 1,
        last_sync_disabled: 0,
        last_sync_skipped: 1,
      };
      return route.fulfill({ status: 200, json: { status: "synced", provider: "ldap", seen: 3, created: 1, updated: 1, disabled: 0, skipped: 1 } });
    }
    if (path === "/api/admin/ldap-config") {
      if (method === "GET") return route.fulfill({ status: 200, json: ldapConfig });
      if (method === "PUT") {
        const body = request.postDataJSON() as Record<string, unknown>;
        ldapConfig = {
          ...ldapConfig,
          ...body,
          configured: true,
          updated_by: "admin",
          bind_password: "",
          bind_password_configured: Boolean(body.bind_password),
          last_sync_status: "",
          last_sync_error: "",
        };
        return route.fulfill({ status: 200, json: ldapConfig });
      }
      if (method === "DELETE") {
        ldapConfig = { configured: false, enabled: false };
        return route.fulfill({ status: 200, json: { deleted: true } });
      }
    }
    if (path === "/api/admin/saml-config") {
      if (method === "GET") {
        if (!samlConfig) return route.fulfill({ status: 404, json: { error: "SAML is not configured for this tenant" } });
        return route.fulfill({ status: 200, json: samlConfig });
      }
      if (method === "PUT") {
        const body = request.postDataJSON() as Record<string, unknown>;
        samlConfig = { ...body, updated_by: "admin" };
        return route.fulfill({ status: 200, json: samlConfig });
      }
      if (method === "DELETE") {
        samlConfig = null;
        return route.fulfill({ status: 200, json: { status: "deleted", tenant: "default" } });
      }
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.locator("#tab-admin").click();

  const ldapPanel = page.getByTestId("admin-ldap-panel");
  const samlPanel = page.getByTestId("admin-saml-panel");
  await expect(page.getByRole("heading", { name: "LDAP / Active Directory" })).toBeVisible();
  await expect(ldapPanel.getByText("LDAP not set up")).toBeVisible();
  await expect(page.getByRole("heading", { name: "SAML 2.0 single sign-on" })).toBeVisible();
  await expect(samlPanel.getByText("SAML not set up")).toBeVisible();

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(ldapPanel.getByText("LDAP پیکربندی‌نشده")).toBeVisible();
  await expect(samlPanel.getByText("SAML پیکربندی‌نشده")).toBeVisible();
  await expect(page.getByRole("heading", { name: "ورود یکپارچه SAML 2.0" })).toBeVisible();

  await page.getByLabel("فعال‌سازی دایرکتوری LDAP").check();
  await page.getByLabel("نشانی LDAP").fill("ldaps://ldap.example.com:636");
  await page.getByLabel("DN اتصال LDAP").fill("cn=svc,dc=example,dc=com");
  await page.getByLabel("گذرواژه اتصال LDAP").fill("bind-password");
  await page.getByLabel("DN پایه LDAP").fill("dc=example,dc=com");
  await page.getByLabel("فیلتر کاربر LDAP").fill("(|(uid={username})(sAMAccountName={username}))");
  await page.getByLabel("نقش پیش‌فرض LDAP").selectOption("operator");
  await page.getByLabel("نقشه‌برداری نقش گروه‌های LDAP").fill("Platform=operator");
  await page.getByRole("button", { name: "ذخیره پیکربندی LDAP" }).click();
  await expect(page.getByText("پیکربندی LDAP ذخیره شد.")).toBeVisible();
  await expect(ldapPanel.getByText("گذرواژه اتصال: پیکربندی‌شده (پوشانده)")).toBeVisible();
  await expect(ldapPanel.getByText("LDAP پیکربندی‌شده")).toBeVisible();
  await page.getByRole("button", { name: "همگام‌سازی دایرکتوری LDAP" }).click();
  await expect(page.getByText("دایرکتوری LDAP همگام‌سازی شد: ۱ ایجادشده، ۱ به‌روزرسانی‌شده، ۰ غیرفعال‌شده، ۱ ردشده.")).toBeVisible();
  await expect(ldapPanel.getByText(/آخرین همگام‌سازی: synced/)).toBeVisible();
  await expect(ldapPanel.getByText("شمارش همگام‌سازی: مشاهده‌شده ۳ · ایجادشده ۱ · به‌روزرسانی‌شده ۱ · غیرفعال‌شده ۰ · ردشده ۱")).toBeVisible();

  await page.getByLabel("فعال‌سازی SSO SAML").check();
  await page.getByLabel("شناسه موجودیت IdP در SAML").fill("https://idp.example.com/metadata");
  await page.getByLabel("نشانی SSO شناسه‌دهنده SAML").fill("https://idp.example.com/sso");
  await page.getByLabel("شناسه موجودیت SP در SAML").fill("https://janus.example.com/saml");
  await page.getByLabel("نشانی ACS در SAML").fill("https://janus.example.com/api/auth/saml/acs");
  await page.getByLabel("دامنه‌های مجاز SAML").fill("example.com");
  await page.getByLabel("نقش پیش‌فرض SAML").selectOption("operator");
  await page.getByLabel("ویژگی ایمیل SAML").fill("email");
  await page.getByLabel("ویژگی نام نمایشی SAML").fill("displayName");
  await page.getByLabel("گواهی PEM شناسه‌دهنده SAML").fill("-----BEGIN CERTIFICATE-----\nTESTCERTVALUE\n-----END CERTIFICATE-----");
  await page.getByRole("button", { name: "ذخیره پیکربندی SAML" }).click();
  await expect(page.getByText("پیکربندی SSO SAML ذخیره شد.")).toBeVisible();
  await expect(samlPanel.getByText("SAML پیکربندی‌شده")).toBeVisible();

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  await page.getByRole("button", { name: "حذف پیکربندی LDAP" }).click();
  await expect(page.getByText("پیکربندی LDAP حذف شد.")).toBeVisible();
  await expect(ldapPanel.getByText("LDAP پیکربندی‌نشده")).toBeVisible();
  await page.getByRole("button", { name: "حذف پیکربندی SAML" }).click();
  await expect(page.getByText("پیکربندی SSO SAML حذف شد.")).toBeVisible();
  await expect(samlPanel.getByText("SAML پیکربندی‌نشده")).toBeVisible();

  await page.getByTestId("locale-select").selectOption("es");
  await expect(page.getByRole("heading", { name: "Inicio de sesión único SAML 2.0" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Guardar configuración LDAP" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Guardar configuración SAML" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByRole("heading", { name: "SAML 2.0 单点登录" })).toBeVisible();
  await expect(page.getByRole("button", { name: "保存 LDAP 配置" })).toBeVisible();
  await expect(page.getByRole("button", { name: "保存 SAML 配置" })).toBeVisible();
});
