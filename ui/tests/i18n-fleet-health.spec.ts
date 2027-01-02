import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

test("Fleet Health panel follows the selected locale", async ({ page }) => {
  const quarantined = new Set<string>();

  await page.route("**/api/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 2, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "2" }, json: [] });
    if (path === "/api/fleet/health" && request.method() === "GET") {
      const badQuarantined = quarantined.has("agent-bad");
      const badAlerts = [
        { rule: "agent_stalled", severity: "high", message: "agent last seen outside the stall window" },
        { rule: "agent_version_drift", severity: "medium", message: 'agent version "0.14.0" differs from recommended 0.15.0' },
        ...(badQuarantined ? [{ rule: "agent_quarantined", severity: "medium", message: "agent is quarantined" }] : []),
      ];
      return route.fulfill({
        status: 200,
        json: {
          generated_at: "2026-06-11T00:00:00Z",
          tenant_id: "default",
          recommended_version: "0.15.0",
          summary: {
            total: 2,
            healthy: 1,
            stalled: 1,
            quarantined: badQuarantined ? 1 : 0,
            version_drift: 1,
            command_failures: 0,
            alerts: badAlerts.length,
          },
          agents: [
            { host_uuid: "agent-good", hostname: "good-agent", os_name: "Linux", agent_version: "0.15.0", last_seen: "2026-06-11T00:00:00Z", stalled: false, quarantined: false, healthy: true, alerts: [] },
            {
              host_uuid: "agent-bad",
              hostname: "bad-agent",
              os_name: "Windows",
              agent_version: "0.14.0",
              last_seen: "2026-06-10T00:00:00Z",
              stalled: true,
              quarantined: badQuarantined,
              ...(badQuarantined ? { quarantine_reason: "suspicious scan output" } : {}),
              healthy: false,
              alerts: badAlerts,
            },
          ],
        },
      });
    }
    if (path === "/api/agents/agent-bad/quarantine" && request.method() === "POST") {
      quarantined.add("agent-bad");
      return route.fulfill({ status: 200, json: { host_uuid: "agent-bad", quarantined: true } });
    }
    if (path === "/api/agents/agent-bad/quarantine/release" && request.method() === "POST") {
      quarantined.delete("agent-bad");
      return route.fulfill({ status: 200, json: { host_uuid: "agent-bad", quarantined: false } });
    }
    if (path === "/api/agents/agent-bad/diagnostics/bundle" && request.method() === "GET") {
      return route.fulfill({ status: 200, json: { host_uuid: "agent-bad", diagnostics: "<redacted>", diagnostics_redactions: 3 } });
    }
    if (path === "/api/fleet/config") return route.fulfill({ status: 200, json: { exclude_dirs: "", min_key_size: 2048, scan_schedule: "daily" } });
    if (path === "/api/retention") return route.fulfill({ status: 200, json: { retention_days: 90, auto_purge: true } });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.locator("#tab-fleet").click();

  const panel = page.getByTestId("fleet-health-panel");
  const summary = panel.getByTestId("fleet-health-summary");
  await expect(panel.getByRole("heading", { name: "Fleet Health, Alerts & Quarantine" })).toBeVisible();
  await expect(summary).toContainText("Agents: 2");
  await expect(panel.getByRole("list", { name: "Fleet health alerts" })).toContainText("good-agent");
  await expect(panel.getByRole("button", { name: "Quarantine bad-agent" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(panel.getByRole("heading", { name: "سلامت ناوگان، هشدارها و قرنطینه" })).toBeVisible();
  await expect(panel.getByRole("button", { name: "تازه‌سازی سلامت" })).toBeVisible();
  await expect(summary).toContainText("عامل‌ها: ۲");
  await expect(summary).toContainText("سالم: ۱");
  await expect(summary).toContainText("متوقف: ۱");
  await expect(summary).toContainText("هشدارها: ۲");
  await expect(summary).toContainText("قرنطینه‌شده: ۰");
  const alerts = panel.getByRole("list", { name: "هشدارهای سلامت ناوگان" });
  await expect(alerts).toContainText("good-agent");
  await expect(alerts).toContainText("سالم");
  await expect(alerts).toContainText("agent_stalled [high]");

  await panel.getByLabel("دلیل قرنطینه").fill("suspicious scan output");
  await panel.getByRole("button", { name: "قرنطینه bad-agent" }).click();
  await expect(panel.getByRole("status")).toContainText("عامل bad-agent قرنطینه شد؛ تحویل فرمان متوقف شد.");
  await expect(summary).toContainText("هشدارها: ۳");
  await expect(summary).toContainText("قرنطینه‌شده: ۱");
  await expect(alerts).toContainText("دلیل قرنطینه: suspicious scan output");
  await expect(panel.getByRole("button", { name: "آزادسازی قرنطینه برای bad-agent" })).toBeVisible();

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  await panel.getByRole("button", { name: "آزادسازی قرنطینه برای bad-agent" }).click();
  await expect(panel.getByRole("status")).toContainText("قرنطینه برای bad-agent آزاد شد.");
  await expect(summary).toContainText("قرنطینه‌شده: ۰");
  await expect(panel.getByRole("button", { name: "قرنطینه bad-agent" })).toBeVisible();

  await panel.getByRole("button", { name: "دانلود بسته تشخیصی برای bad-agent" }).click();
  await expect(panel.getByRole("status")).toContainText("بسته تشخیصی برای bad-agent: ۳ پوشاندن.");

  await page.getByTestId("locale-select").selectOption("es");
  await expect(panel.getByRole("heading", { name: "Salud de flota, alertas y cuarentena" })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Actualizar salud" })).toBeVisible();
  await expect(panel.getByLabel("Motivo de cuarentena")).toBeVisible();
  await expect(panel.getByRole("button", { name: "Poner en cuarentena bad-agent" })).toBeVisible();

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(panel.getByRole("heading", { name: "舰队健康、告警与隔离" })).toBeVisible();
  await expect(panel.getByRole("button", { name: "刷新健康状态" })).toBeVisible();
  await expect(panel.getByLabel("隔离原因")).toBeVisible();
  await expect(panel.getByRole("button", { name: "隔离 bad-agent" })).toBeVisible();
});
