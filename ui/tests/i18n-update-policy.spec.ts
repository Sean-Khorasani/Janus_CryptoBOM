import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const agents = [
  {
    host_uuid: "agent-1", hostname: "finance-01", os_name: "Linux", os_version: "24.04",
    arch: "x86_64", execution_mode: 1, last_seen: "2026-06-11T00:00:00Z", scan_progress: 0,
    current_scan_path: "", cpu_usage: 0, mem_usage: 0, status: "Idle", total_files_scanned: 0,
    agent_version: "1.2.3", observed_ip: "10.0.0.7", dns_name: "finance-01.example.test",
    first_registered_at: "2026-01-01T00:00:00Z", last_registered_at: "2026-06-11T00:00:00Z",
    last_scan_id: "", last_scan_severity: 0, open_findings: 0,
  },
  {
    host_uuid: "agent-2", hostname: "finance-02", os_name: "Linux", os_version: "24.04",
    arch: "x86_64", execution_mode: 1, last_seen: "2026-06-11T00:00:00Z", scan_progress: 0,
    current_scan_path: "", cpu_usage: 0, mem_usage: 0, status: "Idle", total_files_scanned: 0,
    agent_version: "1.2.3", observed_ip: "10.0.0.8", dns_name: "finance-02.example.test",
    first_registered_at: "2026-01-01T00:00:00Z", last_registered_at: "2026-06-11T00:00:00Z",
    last_scan_id: "", last_scan_severity: 0, open_findings: 0,
  },
];

const basePolicy = {
  tenant_id: "default",
  channel: "stable",
  rollout_percent: 100,
  paused: false,
  target_group_ids: [] as string[],
  rollout_rings: [] as Array<Record<string, unknown>>,
  promotion_min_coverage_percent: 0,
  promotion_max_command_failure_percent: 100,
  updated_by: "admin",
};

test("Agent Update Rollout panel follows the selected locale", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-updates");
    localStorage.setItem("janus_role", "admin");
  });
  let saved: Record<string, unknown> | null = null;
  let policy = { ...basePolicy };
  await page.route("**/api/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 2, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "2" }, json: agents });
    if (path === "/api/tenant/update-policy" && request.method() === "GET") return route.fulfill({ status: 200, json: policy });
    if (path === "/api/tenant/update-policy" && request.method() === "PUT") {
      saved = request.postDataJSON() as Record<string, unknown>;
      policy = { ...policy, ...(saved as typeof policy) };
      return route.fulfill({ status: 200, json: policy });
    }
    if (path === "/api/fleet/groups") {
      return route.fulfill({
        status: 200,
        json: [{
          group_id: "grp-win",
          name: "Finance Windows",
          priority: 10,
          enabled: true,
          match_tags: [],
          match_business_services: [],
          match_criticalities: [],
          match_os: [],
          static_host_uuids: [],
        }],
      });
    }
    if (path === "/api/fleet/config") return route.fulfill({ status: 200, json: { exclude_dirs: "", min_key_size: 2048, scan_schedule: "daily" } });
    if (path === "/api/retention") return route.fulfill({ status: 200, json: { retention_days: 90, auto_purge: true } });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.locator("#tab-fleet").click();

  await expect(page.getByRole("heading", { name: "Agent Update Rollout" })).toBeVisible();
  await expect(page.getByRole("list", { name: "Agent version inventory" })).toContainText("1.2.3: 2");
  await expect(page.getByLabel("Update channel")).toHaveValue("stable");

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByRole("heading", { name: "عرضه به‌روزرسانی عامل" })).toBeVisible();
  await expect(page.getByText("آخرین به‌روزرسانی توسط admin")).toBeVisible();
  await expect(page.getByRole("list", { name: "موجودی نسخه‌های عامل" })).toContainText("1.2.3: ۲");
  await expect(page.getByLabel("کانال به‌روزرسانی")).toHaveValue("stable");
  await expect(page.getByLabel("درصد عرضه")).toHaveValue("100");
  await expect(page.getByLabel("شروع نگهداری (UTC)")).toBeVisible();
  await expect(page.getByLabel("پایان نگهداری (UTC)")).toBeVisible();
  await expect(page.getByLabel("توقف به‌روزرسانی‌های عامل")).not.toBeChecked();
  await expect(page.getByText("گروه‌های هدف عامل (هیچ‌کدام انتخاب نشده = همه عامل‌ها)")).toBeVisible();
  await expect(page.getByText("حلقه‌های عرضه مرحله‌ای (اختیاری)")).toBeVisible();
  await expect(page.getByRole("button", { name: "افزودن حلقه عرضه" })).toBeVisible();

  await page.getByLabel("کانال به‌روزرسانی").fill("canary");
  await page.getByLabel("درصد عرضه").fill("25");
  await page.getByLabel("توقف به‌روزرسانی‌های عامل").check();
  await page.getByLabel("شروع نگهداری (UTC)").fill("22:00");
  await page.getByLabel("پایان نگهداری (UTC)").fill("02:00");
  await page.getByLabel("گروه هدف Finance Windows").check();
  await page.getByLabel("حداقل درصد پوشش ارتقای حلقه").fill("90");
  await page.getByLabel("حداکثر درصد خطای فرمان ارتقای حلقه").fill("10");

  await page.getByRole("button", { name: "افزودن حلقه عرضه" }).click();
  await page.getByLabel("نام حلقه ۱").fill("canary");
  await page.getByLabel("درصد حلقه ۱").fill("10");
  await page.getByLabel("گروه Finance Windows در حلقه ۱").check();
  await expect(page.getByTestId("update-ring-1")).toContainText("۱ گروه انتخاب‌شده");
  await page.getByRole("button", { name: "افزودن حلقه عرضه" }).click();
  await page.getByLabel("نام حلقه ۲").fill("broad");
  await page.getByLabel("درصد حلقه ۲").fill("100");
  await expect(page.getByTestId("update-ring-2")).toContainText("فراگیر (باید آخرین حلقه باشد)");
  await expect(page.getByRole("button", { name: "انتقال حلقه ۲ به بالا" })).toBeVisible();

  await page.getByRole("button", { name: "ذخیره سیاست به‌روزرسانی" }).click();
  await expect(page.getByText("سیاست به‌روزرسانی ذخیره شد")).toBeVisible();
  expect(saved).toMatchObject({
    channel: "canary",
    rollout_percent: 25,
    paused: true,
    target_group_ids: ["grp-win"],
    promotion_min_coverage_percent: 90,
    promotion_max_command_failure_percent: 10,
    rollout_rings: [
      { name: "canary", target_group_ids: ["grp-win"], rollout_percent: 10 },
      { name: "broad", target_group_ids: [], rollout_percent: 100 },
    ],
  });

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  await page.getByRole("button", { name: "حذف حلقه ۲" }).click();
  await expect(page.getByTestId("update-ring-2")).toHaveCount(0);

  await page.getByTestId("locale-select").selectOption("es");
  await expect(page.getByRole("heading", { name: "Despliegue de actualización del agente" })).toBeVisible();
  await expect(page.getByLabel("Canal de actualización")).toBeVisible();
  await expect(page.getByRole("button", { name: "Guardar política de actualización" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByRole("heading", { name: "代理更新发布" })).toBeVisible();
  await expect(page.getByLabel("更新通道")).toBeVisible();
  await expect(page.getByRole("button", { name: "保存更新策略" })).toBeVisible();
});

test("Non-admin update policy notice follows the locale", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "viewer-updates");
    localStorage.setItem("janus_role", "viewer");
  });
  await page.route("**/api/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/tenant/update-policy" && request.method() === "GET") return route.fulfill({ status: 200, json: basePolicy });
    if (path === "/api/fleet/groups") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/fleet/config") return route.fulfill({ status: 200, json: { exclude_dirs: "", min_key_size: 2048, scan_schedule: "daily" } });
    if (path === "/api/retention") return route.fulfill({ status: 200, json: { retention_days: 90, auto_purge: true } });
    return route.fulfill({ status: 200, json: [] });
  });
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.locator("#tab-fleet").click();
  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.getByText("更改策略需要管理员角色。")).toBeVisible();
  await expect(page.getByLabel("更新通道")).toBeDisabled();
  await expect(page.getByRole("button", { name: "保存更新策略" })).toBeDisabled();
  await expect(page.getByText("尚无已注册的代理。")).toBeVisible();
});
