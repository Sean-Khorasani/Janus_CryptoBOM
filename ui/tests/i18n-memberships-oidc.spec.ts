import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const initialOIDC = {
  enabled: true,
  issuer_url: "https://idp.example.com/realms/acme",
  client_id: "janus-ui",
  client_secret: "***configured***",
  redirect_url: "https://janus.example.com/api/auth/oidc/callback",
  scopes: ["openid", "profile", "email"],
  allowed_domains: ["acme.example"],
  group_claim: "groups",
  admin_group: "janus-admins",
  operator_group: "janus-operators",
  default_role: "viewer",
  updated_by: "admin",
};

async function setupAdminApis(page: import("@playwright/test").Page) {
  let memberships = [
    {
      username: "carol",
      tenant_id: "default",
      role: "operator",
      created_by: "admin",
      created_at: "2027-01-01T00:00:00Z",
      updated_at: "2027-01-01T00:00:00Z",
    },
  ];
  let oidc = { ...initialOIDC };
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
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(memberships.length) }, json: memberships });
    }
    if (path === "/api/admin/tenant-memberships" && method === "POST") {
      const body = request.postDataJSON() as { username: string; role: string };
      const saved = {
        username: body.username,
        tenant_id: "default",
        role: body.role,
        created_by: "admin",
        created_at: "2027-01-02T00:00:00Z",
        updated_at: "2027-01-02T00:00:00Z",
      };
      memberships.push(saved);
      return route.fulfill({ status: 201, json: saved });
    }
    if (path.startsWith("/api/admin/tenant-memberships/") && method === "PUT") {
      const username = decodeURIComponent(path.slice("/api/admin/tenant-memberships/".length));
      const body = request.postDataJSON() as { role: string };
      const entry = memberships.find(item => item.username === username);
      if (!entry) return route.fulfill({ status: 404, json: { error: "membership not found" } });
      entry.role = body.role;
      return route.fulfill({ status: 200, json: entry });
    }
    if (path.startsWith("/api/admin/tenant-memberships/") && method === "DELETE") {
      const username = decodeURIComponent(path.slice("/api/admin/tenant-memberships/".length));
      memberships = memberships.filter(item => item.username !== username);
      return route.fulfill({ status: 200, json: { status: "revoked", username, tenant_id: "default" } });
    }
    if (path === "/api/admin/oidc-config" && method === "GET") return route.fulfill({ status: 200, json: oidc });
    if (path === "/api/admin/oidc-config" && method === "PUT") {
      const body = request.postDataJSON() as Record<string, unknown>;
      oidc = {
        ...oidc,
        ...(body as typeof oidc),
        client_secret: body.client_secret ? "***configured***" : oidc.client_secret,
        updated_by: "admin",
      };
      return route.fulfill({ status: 200, json: oidc });
    }
    if (path === "/api/admin/oidc-config" && method === "DELETE") {
      return route.fulfill({ status: 200, json: { status: "deleted", tenant: "default" } });
    }
    return route.fulfill({ status: 200, json: [] });
  });
}

test("Tenant memberships and OIDC SSO panels follow the selected locale", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-memberships");
    localStorage.setItem("janus_role", "admin");
  });
  await setupAdminApis(page);
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.locator("#tab-admin").click();

  await expect(page.getByRole("heading", { name: "Tenant Memberships" })).toBeVisible();
  await expect(page.getByRole("table", { name: "Tenant memberships" })).toContainText("carol");
  await expect(page.getByLabel("Membership role for carol")).toHaveValue("operator");
  await expect(page.getByRole("heading", { name: "OIDC single sign-on" })).toBeVisible();
  await expect(page.getByText("Configured - updated by admin")).toBeVisible();
  await expect(page.getByLabel("OIDC issuer URL")).toHaveValue("https://idp.example.com/realms/acme");
  await expect(page.getByRole("button", { name: "Save OIDC config" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByRole("heading", { name: "عضویت‌های مستأجر" })).toBeVisible();
  await expect(page.getByText("به کاربران محلی فعال موجود از مستأجرهای دیگر یک نقش اضافه در این مستأجر اعطا کنید تا بتوانند محدوده را از سربرگ تغییر دهند.")).toBeVisible();
  const membershipsTable = page.getByRole("table", { name: "عضویت‌های مستأجر" });
  await expect(membershipsTable).toContainText("carol");
  for (const header of ["نام کاربری", "نقش", "اعطاشده توسط", "به‌روزرسانی‌شده", "اقدامات"]) {
    await expect(membershipsTable.getByRole("columnheader", { name: header, exact: true })).toBeVisible();
  }
  await expect(page.getByLabel("نقش عضویت برای carol")).toHaveValue("operator");
  await page.getByLabel("نام کاربری عضویت").fill("dave");
  await page.getByLabel("نقش عضویت", { exact: true }).selectOption("admin");
  await page.getByRole("button", { name: "اعطای عضویت" }).click();
  await expect(page.getByText("عضویت برای dave (admin) اعطا شد.")).toBeVisible();
  await page.getByRole("button", { name: "لغو عضویت dave" }).click();
  await expect(page.getByText("عضویت dave لغو شد.")).toBeVisible();

  await expect(page.getByRole("heading", { name: "ورود یکپارچه OIDC" })).toBeVisible();
  await expect(page.getByText("پیکربندی‌شده - به‌روزرسانی توسط admin")).toBeVisible();
  await expect(page.getByLabel("نشانی صادرکننده OIDC")).toHaveValue("https://idp.example.com/realms/acme");
  await expect(page.getByLabel("شناسه کلاینت OIDC")).toHaveValue("janus-ui");
  await expect(page.getByLabel("رمز کلاینت OIDC")).toHaveValue("");
  await expect(page.getByText("Client secret", { exact: false })).toHaveCount(0);
  await expect(page.getByLabel("نشانی بازگشت OIDC")).toBeVisible();
  await expect(page.getByLabel("دامنه‌های OIDC")).toBeVisible();
  await expect(page.getByLabel("دامنه‌های مجاز OIDC")).toHaveValue("acme.example");
  await expect(page.getByLabel("ادعای گروه OIDC")).toHaveValue("groups");
  await expect(page.getByLabel("نقش پیش‌فرض OIDC")).toHaveValue("viewer");
  await expect(page.getByLabel("گروه مدیر OIDC")).toHaveValue("janus-admins");
  await expect(page.getByLabel("گروه اپراتور OIDC")).toHaveValue("janus-operators");
  await expect(page.getByRole("button", { name: "ذخیره پیکربندی OIDC" })).toBeVisible();
  await page.getByRole("button", { name: "ذخیره پیکربندی OIDC" }).click();
  await expect(page.getByText("پیکربندی SSO OIDC ذخیره شد")).toBeVisible();

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  await page.getByRole("button", { name: "حذف پیکربندی OIDC" }).click();
  await expect(page.getByText("پیکربندی SSO OIDC حذف شد")).toBeVisible();
  await expect(page.getByText("پیکربندی‌نشده", { exact: true })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("es");
  await expect(page.getByRole("heading", { name: "Membresías de inquilinos" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Inicio de sesión único OIDC" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Guardar configuración OIDC" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByRole("heading", { name: "租户成员资格" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "OIDC 单点登录" })).toBeVisible();
  await expect(page.getByRole("button", { name: "保存 OIDC 配置" })).toBeVisible();
});

test("Non-admin tenant membership notice follows the locale", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "viewer-memberships");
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
    return route.fulfill({ status: 200, json: [] });
  });
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.locator("#tab-admin").click();
  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByRole("heading", { name: "租户成员资格" })).toBeVisible();
  await expect(page.getByText("管理租户成员资格需要管理员角色。")).toBeVisible();
  await expect(page.getByRole("button", { name: "授予成员资格" })).toHaveCount(0);
});
