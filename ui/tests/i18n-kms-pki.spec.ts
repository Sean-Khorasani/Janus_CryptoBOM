import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

test("KMS and PKI admin panels follow the selected locale", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-secrets");
    localStorage.setItem("janus_role", "admin");
  });
  let kmsConfig: Record<string, unknown> = { configured: false };
  let kmsKeys: Array<Record<string, unknown>> = [];
  let pkiConfig: Record<string, unknown> = { configured: false };
  let pkiCerts: Array<Record<string, unknown>> = [];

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
    if (path === "/api/kms/keys" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(kmsKeys.length) }, json: kmsKeys });
    }
    if (path === "/api/admin/kms/sync" && method === "POST") {
      kmsKeys = [
        {
          key_id: "key-a",
          provider: "aws_kms",
          key_spec: "RSA_2048",
          key_usage: "ENCRYPT_DECRYPT",
          key_state: "PendingDeletion",
          key_manager: "CUSTOMER",
          enabled: true,
          multi_region: true,
          latest_version: 2,
          creation_date: "2027-01-01T00:00:00Z",
        },
      ];
      kmsConfig = { ...kmsConfig, last_sync_status: "synced", last_sync_at: "2027-01-01T04:00:00Z", last_sync_count: 2 };
      return route.fulfill({ status: 200, json: { status: "synced", provider: "aws_kms", count: 2, total_keys: 2, truncated: false } });
    }
    if (path === "/api/admin/kms") {
      if (method === "GET") return route.fulfill({ status: 200, json: kmsConfig });
      if (method === "PUT") {
        const body = request.postDataJSON() as Record<string, unknown>;
        kmsConfig = {
          ...kmsConfig,
          ...body,
          configured: true,
          updated_by: "admin",
          secret_configured: Boolean(body.secret_access_key),
          session_token_configured: Boolean(body.session_token),
        };
        return route.fulfill({ status: 200, json: kmsConfig });
      }
      if (method === "DELETE") {
        kmsConfig = { configured: false };
        return route.fulfill({ status: 200, json: { deleted: true } });
      }
    }
    if (path === "/api/pki/certificates" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(pkiCerts.length) }, json: pkiCerts });
    }
    if (path === "/api/admin/pki/sync" && method === "POST") {
      pkiCerts = [
        {
          serial_number: "AA11",
          provider: "vault",
          common_name: "edge.example",
          issuer: "CN=Test CA",
          not_after: "2028-01-01T00:00:00Z",
        },
      ];
      pkiConfig = { ...pkiConfig, last_inventory_status: "synced", last_inventory_synced_at: "2027-01-01T06:00:00Z", last_inventory_count: 1 };
      return route.fulfill({ status: 200, json: { status: "synced", provider: "vault", count: 1, total_keys: 1, truncated: false } });
    }
    if (path === "/api/admin/pki") {
      if (method === "GET") return route.fulfill({ status: 200, json: pkiConfig });
      if (method === "PUT") {
        const body = request.postDataJSON() as Record<string, unknown>;
        pkiConfig = { ...pkiConfig, ...body, configured: true, updated_by: "admin", token_configured: Boolean(body.token) };
        return route.fulfill({ status: 200, json: pkiConfig });
      }
      if (method === "DELETE") {
        pkiConfig = { configured: false };
        return route.fulfill({ status: 200, json: { deleted: true } });
      }
    }
    if (path === "/api/certificates/issue" && method === "POST") {
      return route.fulfill({
        status: 200,
        json: {
          serial_number: "55AA",
          common_name: "web.example",
          not_after: "2028-01-01T00:00:00Z",
          certificate: "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----",
        },
      });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.locator("#tab-admin").click();

  await expect(page.getByRole("heading", { name: "External KMS key inventory (AWS KMS / Vault Transit)" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "External PKI (Vault / Venafi / Keyfactor)" })).toBeVisible();
  await expect(page.getByText("No external KMS configuration yet.")).toBeVisible();
  await expect(page.getByText("No external PKI configuration yet.")).toBeVisible();

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByRole("heading", { name: "موجودی کلیدهای KMS خارجی (AWS KMS / Vault Transit)" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "PKI خارجی (Vault / Venafi / Keyfactor)" })).toBeVisible();
  await expect(page.getByText("هنوز پیکربندی KMS خارجی وجود ندارد.")).toBeVisible();
  await expect(page.getByText("هنوز پیکربندی PKI خارجی وجود ندارد.")).toBeVisible();
  await expect(page.getByRole("button", { name: "تازه‌سازی KMS" })).toBeVisible();
  await expect(page.getByRole("button", { name: "تازه‌سازی PKI" })).toBeVisible();

  await page.getByLabel("منطقه KMS").fill("us-east-1");
  await page.getByLabel("نشانی نقطه پایانی KMS").fill("https://kms.us-east-1.amazonaws.com");
  await page.getByLabel("شناسه کلید دسترسی KMS").fill("AKIA12345678");
  await page.getByLabel("کلید دسترسی محرمانه KMS", { exact: true }).fill("aws-secret");
  await page.getByLabel("توکن نشست KMS", { exact: true }).fill("aws-session");
  await page.getByRole("button", { name: "ذخیره پیکربندی KMS" }).click();
  await expect(page.getByText("پیکربندی موجودی KMS ذخیره شد.")).toBeVisible();
  await expect(page.getByText("رمز: پیکربندی‌شده (پوشانده) · توکن نشست: پیکربندی‌شده (پوشانده)")).toBeVisible();
  await page.getByRole("button", { name: "همگام‌سازی موجودی KMS" }).click();
  await expect(page.getByText("۲ کلید AWS KMS همگام‌سازی شد.")).toBeVisible();
  await expect(page.getByText(/آخرین همگام‌سازی: synced/)).toBeVisible();
  await expect(page.getByText("موجودی کلیدهای KMS همگام‌سازی‌شده (۱)")).toBeVisible();
  const kmsTable = page.getByRole("table", { name: "موجودی کلیدهای KMS" });
  for (const header of ["شناسه کلید", "مشخصات", "کاربرد", "وضعیت", "مدیر", "فعال", "آخرین نسخه", "ایجادشده"]) {
    await expect(kmsTable.getByRole("columnheader", { name: header, exact: true })).toBeVisible();
  }
  await expect(kmsTable).toContainText("key-a");
  await expect(kmsTable).toContainText("RSA_2048");
  await expect(kmsTable).toContainText("چندمنطقه‌ای");

  await page.getByLabel("نشانی پایه PKI").fill("https://vault.example:8200");
  await page.getByLabel("مسیر PKI").fill("pki");
  await page.getByLabel("نقش PKI").fill("web-server");
  await page.getByLabel("فضای نام PKI").fill("team-a");
  await page.getByLabel("توکن PKI", { exact: true }).fill("hvs-token");
  await page.getByRole("button", { name: "ذخیره پیکربندی PKI" }).click();
  await expect(page.getByText("پیکربندی PKI خارجی ذخیره شد.")).toBeVisible();
  await expect(page.getByText("توکن: پیکربندی‌شده (پوشانده)")).toBeVisible();
  await page.getByRole("button", { name: "همگام‌سازی موجودی PKI" }).click();
  await expect(page.getByText("۱ گواهی Vault همگام‌سازی شد.")).toBeVisible();
  await expect(page.getByText("موجودی گواهی‌های همگام‌سازی‌شده (۱)")).toBeVisible();
  const pkiTable = page.getByRole("table", { name: "موجودی گواهی‌های PKI" });
  for (const header of ["سریال", "ارائه‌دهنده", "نام مشترک", "صادرکننده", "انقضا", "وضعیت"]) {
    await expect(pkiTable.getByRole("columnheader", { name: header, exact: true })).toBeVisible();
  }
  await expect(pkiTable).toContainText("AA11");
  await expect(pkiTable).toContainText("معتبر");

  await page.getByLabel("CSR PEM در PKI").fill("-----BEGIN CERTIFICATE REQUEST-----\nTEST\n-----END CERTIFICATE REQUEST-----");
  await page.getByRole("button", { name: "صدور گواهی", exact: true }).click();
  await expect(page.getByText("گواهی 55AA برای web.example از طریق Vault PKI صادر شد.")).toBeVisible();
  await expect(page.getByText("سریال: 55AA")).toBeVisible();
  await expect(page.getByText("نام مشترک: web.example")).toBeVisible();

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  await page.getByRole("button", { name: "حذف پیکربندی KMS" }).click();
  await expect(page.getByText("پیکربندی موجودی KMS حذف شد.")).toBeVisible();
  await page.getByRole("button", { name: "حذف پیکربندی PKI" }).click();
  await expect(page.getByText("پیکربندی PKI خارجی حذف شد.")).toBeVisible();

  await page.getByTestId("locale-select").selectOption("es");
  await expect(page.getByRole("heading", { name: "Inventario de claves KMS externas (AWS KMS / Vault Transit)" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "PKI externa (Vault / Venafi / Keyfactor)" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Guardar configuración KMS" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Guardar configuración PKI" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByRole("heading", { name: "外部 KMS 密钥清单（AWS KMS / Vault Transit）" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "外部 PKI（Vault / Venafi / Keyfactor）" })).toBeVisible();
  await expect(page.getByRole("button", { name: "保存 KMS 配置" })).toBeVisible();
  await expect(page.getByRole("button", { name: "保存 PKI 配置" })).toBeVisible();
});
