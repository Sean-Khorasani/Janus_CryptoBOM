import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const findings = [{
  finding_id: "f-i18n-1", host_uuid: "h-i18n", severity: 5,
  title: "RSA-2048 signature is quantum-vulnerable", description: "Legacy RSA signature.",
  algorithm: "RSA-2048", asset_ref: "nginx.conf:12", status: "open", policy_rule_id: "JANUS-PQC-001",
  confidence: 0.94, created_at: "2027-01-02T15:04:05Z", updated_at: "2027-01-02T15:04:05Z",
}];

const timeline = [
  {
    event_id: "evt-1", finding_id: "f-i18n-1", host_uuid: "h-i18n", event_type: "status_change",
    from_status: "open", to_status: "remediated", actor: "operator", reason: "Patched listener config",
    occurred_at: "2027-01-03T10:00:00Z",
  },
  {
    event_id: "evt-2", finding_id: "f-i18n-1", host_uuid: "h-i18n", event_type: "reopened",
    from_status: "remediated", to_status: "open", actor: "admin", reason: "Regression observed",
    occurred_at: "2027-01-04T11:00:00Z",
  },
];

const comments = [{
  comment_id: "c-1", finding_id: "f-i18n-1", actor: "operator",
  body: "Investigating the listener configuration.", created_at: "2027-01-03T10:05:00Z",
}];

test("finding timeline drawer follows the selected locale", async ({ page }) => {
  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({
        status: 200,
        json: {
          assets: 1, components: 0, findings: 1, critical_findings: 1, high_findings: 0,
          open_migrations: 0, readiness_score: 62, stalled_agents: 0, algorithm_histogram: { "RSA-2048": 1 },
        },
      });
    }
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/findings" && request.method() === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: findings });
    }
    if (path === "/api/findings/views" || path.startsWith("/api/findings/views/")) return route.fulfill({ status: 404, json: { error: "not found" } });
    if (path === "/api/findings/f-i18n-1/timeline") return route.fulfill({ status: 200, json: timeline });
    if (path === "/api/findings/f-i18n-1/comments") return route.fulfill({ status: 200, json: comments });
    if (path === "/api/findings/f-i18n-1/assign") return route.fulfill({ status: 200, json: { assigned_to: "bob", due_date: "2027-02-01" } });
    if (path === "/api/components") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/migrations") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/sla/metrics") return route.fulfill({ status: 200, json: {} });
    if (path === "/api/llm/status") return route.fulfill({ status: 200, json: { enabled: false } });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-overview") !== null);
  await page.getByRole("button", { name: /^View history for finding RSA-2048/ }).first().click();
  const dialog = page.getByRole("dialog", { name: "Finding lifecycle history" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("heading", { name: "Finding History" })).toBeVisible();
  await expect(dialog.getByText("status change", { exact: true })).toBeVisible();
  await expect(dialog.getByText("reopened", { exact: true })).toBeVisible();
  await expect(dialog.getByText("Assignment", { exact: true })).toBeVisible();
  await expect(dialog.getByLabel("Assign finding to")).toHaveValue("bob");
  await expect(dialog.getByText("Comments (1)", { exact: true })).toBeVisible();
  await expect(dialog.getByText("Investigating the listener configuration.", { exact: true })).toBeVisible();
  await expect(dialog.getByPlaceholder("Add an investigation note…")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Comment" })).toBeVisible();
  await dialog.getByRole("button", { name: "Close timeline" }).click();
  await expect(dialog).toHaveCount(0);

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await page.getByRole("button", { name: /^مشاهده تاریخچه یافته RSA-2048/ }).first().click();
  const faDialog = page.getByRole("dialog", { name: "تاریخچه چرخه عمر یافته" });
  await expect(faDialog).toBeVisible();
  await expect(faDialog.getByRole("heading", { name: "تاریخچه یافته" })).toBeVisible();
  await expect(faDialog.getByText("تغییر وضعیت", { exact: true })).toBeVisible();
  await expect(faDialog.getByText("بازگشایی", { exact: true })).toBeVisible();
  await expect(faDialog.getByText("تخصیص", { exact: true })).toBeVisible();
  await expect(faDialog.getByLabel("تخصیص یافته به")).toHaveValue("bob");
  await expect(faDialog.getByText("نظرات (۱)", { exact: true })).toBeVisible();
  await expect(faDialog.getByText("هنوز نظری وجود ندارد.", { exact: true })).toHaveCount(0);
  await expect(faDialog.getByText("Investigating the listener configuration.", { exact: true })).toBeVisible();
  await expect(faDialog.getByPlaceholder("افزودن یادداشت بررسی…")).toBeVisible();
  await expect(faDialog.getByRole("button", { name: "نظر" })).toBeVisible();
  await expect(faDialog.getByText("توسط", { exact: true }).first()).toBeVisible();

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);
  await faDialog.getByRole("button", { name: "بستن تاریخچه" }).click();

  await page.getByTestId("locale-select").selectOption("es");
  await page.getByRole("button", { name: /^Ver historial del hallazgo RSA-2048/ }).first().click();
  const esDialog = page.getByRole("dialog", { name: "Historial del ciclo de vida del hallazgo" });
  await expect(esDialog.getByRole("heading", { name: "Historial del hallazgo" })).toBeVisible();
  await expect(esDialog.getByText("Asignación", { exact: true })).toBeVisible();
  await expect(esDialog.getByText("Comentarios (1)", { exact: true })).toBeVisible();
  await esDialog.getByRole("button", { name: "Cerrar cronología" }).click();

  await page.getByTestId("locale-select").selectOption("zh");
  await page.getByRole("button", { name: /^查看发现 RSA-2048/ }).first().click();
  const zhDialog = page.getByRole("dialog", { name: "发现生命周期历史" });
  await expect(zhDialog.getByRole("heading", { name: "发现历史" })).toBeVisible();
  await expect(zhDialog.getByText("分配", { exact: true })).toBeVisible();
  await expect(zhDialog.getByText("评论（1）", { exact: true })).toBeVisible();
  await zhDialog.getByRole("button", { name: "关闭时间线" }).click();
});
