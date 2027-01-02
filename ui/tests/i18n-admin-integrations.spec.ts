import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

test("Policy Git and CMDB admin integration panels follow the selected locale", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-integrations");
    localStorage.setItem("janus_role", "admin");
  });
  let gitConfig: Record<string, unknown> = { configured: false };
  let cmdbConfig: Record<string, unknown> = { configured: false };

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
    if (path === "/api/admin/policy-git") {
      if (method === "GET") return route.fulfill({ status: 200, json: gitConfig });
      if (method === "PUT") {
        const body = request.postDataJSON() as Record<string, unknown>;
        gitConfig = {
          configured: true,
          tenant_id: "default",
          provider: body.provider,
          base_url: body.base_url,
          repository: body.repository,
          branch: body.branch,
          path: body.path,
          token_configured: Boolean(body.token),
          write_back_status: Boolean(body.write_back_status),
          status_context: body.status_context,
          last_sync_status: "",
          last_commit_sha: "",
          last_proposal_id: "",
          last_writeback_state: "",
          last_writeback_error: "",
        };
        return route.fulfill({ status: 200, json: gitConfig });
      }
      if (method === "DELETE") {
        gitConfig = { configured: false };
        return route.fulfill({ status: 200, json: { deleted: true } });
      }
    }
    if (path === "/api/admin/policy-git/sync" && method === "POST") {
      gitConfig = {
        ...gitConfig,
        last_sync_status: "pending_approval",
        last_synced_at: "2027-01-01T01:00:00Z",
        last_commit_sha: "abc123def456",
        last_proposal_id: "prop-1",
        last_writeback_state: "success",
        last_writeback_context: "ci/janus-policy",
        last_writeback_sha: "commit-sha-123456",
        last_writeback_at: "2027-01-01T01:00:01Z",
      };
      return route.fulfill({
        status: 201,
        json: {
          status: "pending_approval",
          proposal: { proposal_id: "prop-1", version: "git-policy-1", action: "import" },
          git: { provider: "github", repository: "acme/policies", branch: "main", path: "policies/security.yaml" },
        },
      });
    }
    if (path === "/api/admin/cmdb") {
      if (method === "GET") return route.fulfill({ status: 200, json: cmdbConfig });
      if (method === "PUT") {
        const body = request.postDataJSON() as Record<string, unknown>;
        cmdbConfig = {
          configured: true,
          tenant_id: "default",
          provider: body.provider,
          base_url: body.base_url,
          resource: body.resource,
          query: body.query,
          username: body.username,
          password_configured: Boolean(body.password),
          field_mapping: body.field_mapping,
          last_sync_status: "",
          last_matched: 0,
          last_updated: 0,
          last_unmatched: 0,
          last_skipped: 0,
        };
        return route.fulfill({ status: 200, json: cmdbConfig });
      }
      if (method === "DELETE") {
        cmdbConfig = { configured: false };
        return route.fulfill({ status: 200, json: { deleted: true } });
      }
    }
    if (path === "/api/admin/cmdb/sync" && method === "POST") {
      cmdbConfig = {
        ...cmdbConfig,
        last_sync_status: "synced",
        last_synced_at: "2027-01-01T02:00:00Z",
        last_matched: 3,
        last_updated: 1,
        last_unmatched: 1,
        last_skipped: 0,
      };
      return route.fulfill({ status: 200, json: { status: "synced", provider: "servicenow", matched: 3, updated: 1, unmatched: 1, skipped: 0 } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.locator("#tab-admin").click();

  await expect(page.getByRole("heading", { name: "Policy Git sync" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "CMDB inventory sync" })).toBeVisible();
  await expect(page.getByText("No Policy Git sync configuration yet.")).toBeVisible();
  await expect(page.getByText("No CMDB sync configuration yet.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Save policy Git config" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Save CMDB config" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByRole("heading", { name: "همگام‌سازی Git سیاست" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "همگام‌سازی موجودی CMDB" })).toBeVisible();
  await expect(page.getByText("هنوز پیکربندی همگام‌سازی Git سیاست وجود ندارد.")).toBeVisible();
  await expect(page.getByText("هنوز پیکربندی همگام‌سازی CMDB وجود ندارد.")).toBeVisible();

  await page.getByLabel("مخزن Git سیاست").fill("acme/policies");
  await page.getByLabel("شاخه Git سیاست").fill("main");
  await page.getByLabel("مسیر Git سیاست").fill("policies/security.yaml");
  await page.getByLabel("نشانی پایه Git سیاست").fill("https://api.github.com");
  await page.getByLabel("توکن Git سیاست", { exact: true }).fill("token-value");
  await page.getByLabel("وضعیت بازنویسی Git سیاست").check();
  await page.getByLabel("زمینه وضعیت Git سیاست").fill("ci/janus-policy");
  await page.getByRole("button", { name: "ذخیره پیکربندی Git سیاست" }).click();
  await expect(page.getByText("پیکربندی همگام‌سازی Git سیاست ذخیره شد.")).toBeVisible();
  await expect(page.getByText("توکن: پیکربندی‌شده (پوشانده)")).toBeVisible();
  await expect(page.getByText("بازنویسی وضعیت کامیت: فعال (ci/janus-policy)")).toBeVisible();
  await page.getByRole("button", { name: "همگام‌سازی فوری Git سیاست" }).click();
  await expect(page.getByText("پیشنهاد سیاست prop-1 (import) برای git-policy-1 از github acme/policies@main:policies/security.yaml آماده شد")).toBeVisible();
  await expect(page.getByText(/آخرین همگام‌سازی: pending_approval/)).toBeVisible();
  await expect(page.getByText("پیشنهاد: prop-1")).toBeVisible();

  await page.getByLabel("نشانی پایه CMDB").fill("https://instance.service-now.com");
  await page.getByLabel("منبع CMDB").fill("cmdb_ci");
  await page.getByLabel("پرس‌وجوی CMDB").fill("install_status=1");
  await page.getByLabel("نام کاربری CMDB").fill("svc-janus");
  await page.getByLabel("گذرواژه CMDB", { exact: true }).fill("cmdb-password");
  await page.getByLabel("JSON نقشه‌برداری فیلدهای CMDB").fill('{"owner":"assigned_to"}');
  await page.getByRole("button", { name: "ذخیره پیکربندی CMDB" }).click();
  await expect(page.getByText("پیکربندی همگام‌سازی CMDB ذخیره شد.")).toBeVisible();
  await expect(page.getByText("گذرواژه: پیکربندی‌شده (پوشانده)")).toBeVisible();
  await page.getByRole("button", { name: "همگام‌سازی فوری CMDB" }).click();
  await expect(page.getByText("همگام‌سازی CMDB کامل شد: ۳ مطابقت، ۱ به‌روزرسانی، ۱ بدون مطابقت، ۰ ردشده.")).toBeVisible();
  await expect(page.getByText("شمارش‌ها: ۳ مطابقت / ۱ به‌روزرسانی / ۱ بدون مطابقت / ۰ ردشده")).toBeVisible();

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  await page.getByRole("button", { name: "حذف پیکربندی Git سیاست" }).click();
  await expect(page.getByText("پیکربندی همگام‌سازی Git سیاست حذف شد.")).toBeVisible();
  await page.getByRole("button", { name: "حذف پیکربندی CMDB" }).click();
  await expect(page.getByText("پیکربندی همگام‌سازی CMDB حذف شد.")).toBeVisible();

  await page.getByTestId("locale-select").selectOption("es");
  await expect(page.getByRole("heading", { name: "Sincronización de políticas con Git" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Sincronización de inventario CMDB" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Guardar configuración Git de políticas" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Guardar configuración CMDB" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByRole("heading", { name: "策略 Git 同步" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "CMDB 清单同步" })).toBeVisible();
  await expect(page.getByRole("button", { name: "保存策略 Git 配置" })).toBeVisible();
  await expect(page.getByRole("button", { name: "保存 CMDB 配置" })).toBeVisible();
});
