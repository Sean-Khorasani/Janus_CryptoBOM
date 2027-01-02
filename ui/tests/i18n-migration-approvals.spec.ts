import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

test("Migration approvals panel follows the selected locale", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-voter");
    localStorage.setItem("janus_role", "admin");
  });
  let policy = { required_approvals: 0, configured: false };
  const items: Array<Record<string, unknown>> = [
    {
      command_id: "cmd-alpha-123456", host_uuid: "host-a1", target_service: "nginx", config_path: "/etc/nginx.conf",
      dry_run: false, delivery_status: "pending_approval", approval_status: "pending", approval_required: 2,
      approval_count: 0, requester: "requester-b", issued_at: "2027-01-12T08:00:00Z", approvals: [],
    },
    {
      command_id: "cmd-self-1234567", host_uuid: "host-a1", target_service: "sshd", config_path: "/etc/ssh/sshd_config",
      dry_run: false, delivery_status: "pending_approval", approval_status: "pending", approval_required: 2,
      approval_count: 0, requester: "admin-voter", issued_at: "2027-01-12T08:05:00Z", approvals: [],
    },
    {
      command_id: "cmd-beta-123456", host_uuid: "host-a2", target_service: "nginx", config_path: "/etc/nginx.conf",
      dry_run: false, delivery_status: "pending_approval", approval_status: "pending", approval_required: 2,
      approval_count: 0, requester: "requester-c", issued_at: "2027-01-12T08:10:00Z", approvals: [],
    },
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
    if (path === "/api/migrations") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/migrations/approval-policy") {
      if (method === "GET") return route.fulfill({ status: 200, json: policy });
      if (method === "PUT") {
        const body = request.postDataJSON() as { required_approvals: number };
        policy = { required_approvals: body.required_approvals, configured: true };
        return route.fulfill({ status: 200, json: { ...policy, updated_by: "admin-voter" } });
      }
      if (method === "DELETE") {
        policy = { required_approvals: 0, configured: false };
        return route.fulfill({ status: 200, json: { deleted: true } });
      }
    }
    if (path === "/api/migrations/approvals" && method === "GET") {
      const status = url.searchParams.get("status") || "pending";
      return route.fulfill({ status: 200, json: items.filter(item => status === "all" || item.approval_status === status) });
    }
    if (path.startsWith("/api/migrations/approvals/") && method === "POST") {
      const commandId = decodeURIComponent(path.slice("/api/migrations/approvals/".length));
      const body = request.postDataJSON() as { decision: string; note?: string };
      const entry = items.find(item => item.command_id === commandId);
      if (!entry) return route.fulfill({ status: 404, json: { error: "command not found" } });
      const approvals = (entry.approvals as Array<Record<string, unknown>>) || [];
      approvals.push({ approver: "admin-voter", decision: body.decision, note: body.note || "", created_at: "2027-01-12T09:00:00Z" });
      entry.approvals = approvals;
      entry.approval_count = approvals.length;
      if (body.decision === "reject") {
        entry.approval_status = "rejected";
        entry.delivery_status = "rejected";
      } else if (approvals.length >= Number(entry.approval_required)) {
        entry.approval_status = "approved";
        entry.delivery_status = "queued";
      }
      return route.fulfill({ status: 200, json: entry });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-migrations") !== null);
  await page.locator("#tab-migrations").click();
  const panel = page.getByTestId("migration-approvals-panel");
  await expect(panel).toBeVisible();
  await expect(panel).toContainText("Approval policy off");

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(panel.getByRole("heading", { name: "تأییدیه‌های m-of-n مهاجرت" })).toBeVisible();
  await expect(panel).toContainText("سیاست تأیید خاموش");
  await expect(page.getByLabel("فیلتر تأییدیه‌های مهاجرت")).toBeVisible();
  await expect(page.getByRole("button", { name: "تازه‌سازی" })).toBeVisible();
  await expect(page.getByRole("table", { name: "تأییدیه‌های فرمان مهاجرت" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "فرمان / هدف", exact: true })).toBeVisible();

  await page.getByLabel("تأییدیه‌های لازم مهاجرت").fill("2");
  await page.getByRole("button", { name: "ذخیره سیاست", exact: true }).click();
  await expect(page.getByText("سیاست تأییدیه مهاجرت ذخیره شد.")).toBeVisible();
  await expect(panel).toContainText("فعال: ۲ تأیید لازم است");
  await expect(panel.getByRole("button", { name: "حذف سیاست" })).toBeVisible();

  await expect(page.getByTestId("approval-command-cmd-self-1234567")).toContainText("فرمان خودتان (مدیر دیگری باید تصمیم بگیرد)");
  await expect(page.getByRole("button", { name: "تأیید فرمان cmd-self-1234567" })).toHaveCount(0);

  await page.getByLabel("یادداشت تأیید برای cmd-alpha-123456").fill("بررسی شد");
  await page.getByRole("button", { name: "تأیید فرمان cmd-alpha-123456" }).click();
  await expect(page.getByText("تأیید ثبت شد (۱ از ۲).")).toBeVisible();
  const alphaRow = page.getByTestId("approval-command-cmd-alpha-123456");
  await expect(alphaRow).toContainText("۱ / ۲ (pending)");
  await expect(alphaRow).toContainText("رأی شما ثبت شد");

  await page.getByLabel("یادداشت تأیید برای cmd-beta-123456").fill("پرریسک");
  await page.getByRole("button", { name: "رد فرمان cmd-beta-123456" }).click();
  await expect(page.getByText("فرمان رد شد (rejected).")).toBeVisible();
  await expect(page.getByTestId("approval-command-cmd-beta-123456")).toHaveCount(0);
  await page.getByLabel("فیلتر تأییدیه‌های مهاجرت").selectOption("rejected");
  await expect(page.getByTestId("approval-command-cmd-beta-123456")).toBeVisible();

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  await page.getByRole("button", { name: "حذف سیاست" }).click();
  await expect(page.getByText("سیاست تأییدیه مهاجرت حذف شد؛ مهاجرت‌های فعال جدید نگه داشته نمی‌شوند.")).toBeVisible();
  await expect(panel).toContainText("سیاست تأیید خاموش");

  await page.getByTestId("locale-select").selectOption("es");
  await expect(panel.getByRole("heading", { name: "Aprobaciones m-de-n de migración" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Guardar política", exact: true })).toBeVisible();
  await expect(page.getByLabel("Filtrar aprobaciones de migración")).toBeVisible();

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(panel.getByRole("heading", { name: "迁移 m-of-n 审批" })).toBeVisible();
  await expect(page.getByRole("button", { name: "保存策略", exact: true })).toBeVisible();
  await expect(page.getByLabel("筛选迁移审批")).toBeVisible();
});

test("Non-admin migration approvals notice follows the locale", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "operator-a");
    localStorage.setItem("janus_role", "operator");
  });
  await page.route("**/api/**", route => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/migrations") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/migrations/approval-policy") {
      return route.fulfill({ status: 200, json: { required_approvals: 3, configured: true, updated_by: "root" } });
    }
    if (path === "/api/migrations/approvals") {
      return route.fulfill({
        status: 200,
        json: [{
          command_id: "cmd-ro-1", host_uuid: "h1", target_service: "nginx", config_path: "/etc/nginx.conf",
          dry_run: false, delivery_status: "pending_approval", approval_status: "pending", approval_required: 3,
          approval_count: 1, requester: "maker", issued_at: "2027-01-12T08:00:00Z", approvals: [],
        }],
      });
    }
    return route.fulfill({ status: 200, json: [] });
  });
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-migrations") !== null);
  await page.locator("#tab-migrations").click();
  await page.getByTestId("locale-select").selectOption("zh");
  const panel = page.getByTestId("migration-approvals-panel");
  await expect(panel.getByRole("heading", { name: "迁移 m-of-n 审批" })).toBeVisible();
  await expect(panel).toContainText("已启用：需要 3 个审批");
  await expect(panel).toContainText("1 / 3（pending）");
  await expect(panel).toContainText("配置或投票迁移审批需要管理员角色。");
  await expect(page.getByLabel("所需迁移审批数")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "批准命令 cmd-ro-1" })).toHaveCount(0);
});
