import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { createLocaleFormatters, INTL_LOCALES } from "../src/i18n/format";

test.describe("locale-aware formatters", () => {
  const date = new Date(2027, 0, 2, 15, 4, 5);

  test("numbers, percents, currency and dates follow each locale", () => {
    const en = createLocaleFormatters("en");
    const fa = createLocaleFormatters("fa");
    const zh = createLocaleFormatters("zh");
    const es = createLocaleFormatters("es");

    expect(INTL_LOCALES).toEqual({ en: "en-US", fa: "fa-IR", zh: "zh-CN", es: "es-ES" });
    expect(en.intlLocale).toBe("en-US");

    expect(en.formatNumber(1234567)).toBe("1,234,567");
    expect(fa.formatNumber(1234567)).toBe("۱٬۲۳۴٬۵۶۷");
    expect(zh.formatNumber(1234567)).toBe("1,234,567");
    expect(es.formatNumber(1234567)).toBe("1.234.567");

    expect(en.formatDateTime(date)).toBe("1/2/2027, 3:04:05 PM");
    expect(fa.formatDateTime(date)).toBe("۱۴۰۵/۱۰/۱۲, ۱۵:۰۴:۰۵");
    expect(zh.formatDateTime(date)).toBe("2027/1/2 15:04:05");
    expect(es.formatDateTime(date)).toBe("2/1/2027, 15:04:05");

    expect(en.formatDate(date)).toBe("1/2/2027");
    expect(fa.formatDate(date)).toBe("۱۴۰۵/۱۰/۱۲");
    expect(zh.formatDate(date)).toBe("2027/1/2");
    expect(es.formatDate(date)).toBe("2/1/2027");

    const shortDate = { year: "numeric", month: "short", day: "numeric" } as const;
    expect(en.formatDate(date, "-", shortDate)).toBe("Jan 2, 2027");
    expect(fa.formatDate(date, "-", shortDate)).toBe("۱۲ دی ۱۴۰۵");
    expect(zh.formatDate(date, "-", shortDate)).toBe("2027年1月2日");
    expect(es.formatDate(date, "-", shortDate)).toBe("2 ene 2027");

    expect(en.formatTime(date)).toBe("3:04:05 PM");
    expect(zh.formatTime(date)).toBe("15:04:05");

    const oneDecimal = { minimumFractionDigits: 1, maximumFractionDigits: 1 };
    expect(en.formatPercent(0.5, oneDecimal)).toBe("50.0%");
    expect(fa.formatPercent(0.5, oneDecimal)).toBe("۵۰٫۰٪");
    expect(zh.formatPercent(0.5, oneDecimal)).toBe("50.0%");
    expect(es.formatPercent(0.5, oneDecimal)).toBe("50,0\u00a0%");
    expect(en.formatPercentValue(12.3, oneDecimal)).toBe("12.3%");
    expect(fa.formatPercentValue(12.3, oneDecimal)).toBe("۱۲٫۳٪");

    const fourDecimals = { minimumFractionDigits: 4, maximumFractionDigits: 4 };
    expect(en.formatCurrency(0.1234, "USD", fourDecimals)).toBe("$0.1234");
    expect(fa.formatCurrency(0.1234, "USD", fourDecimals)).toContain("۰٫۱۲۳۴");
    expect(es.formatCurrency(0.1234, "USD", fourDecimals)).toBe("0,1234\u00a0$");

    const relativeOptions = { style: "narrow", numeric: "always" } as const;
    expect(en.formatRelativeTime(-12, "second", relativeOptions)).toBe("12s ago");
    expect(fa.formatRelativeTime(-12, "second", relativeOptions)).toBe("۱۲ ثانیه پیش");
    expect(zh.formatRelativeTime(-12, "second", relativeOptions)).toBe("12秒前");
    expect(es.formatRelativeTime(-12, "second", relativeOptions)).toBe("hace 12 s");
  });

  test("empty and invalid dates use the caller fallback", () => {
    const en = createLocaleFormatters("en");
    expect(en.formatDateTime(undefined)).toBe("-");
    expect(en.formatDateTime(null, "never")).toBe("never");
    expect(en.formatDateTime("", "—")).toBe("—");
    expect(en.formatDate("not-a-date", "n/a")).toBe("n/a");
    expect(en.formatTime("not-a-date", "-")).toBe("-");
  });
});

test.describe("localized dashboard rendering", () => {
  test.use({ timezoneId: "UTC" });

  const asset = {
    host_uuid: "agent-i18n", hostname: "i18n-node-01", os_name: "Linux", os_version: "24.04",
    arch: "x86_64", execution_mode: 1, last_seen: "2027-01-02T15:04:05Z", scan_progress: 100,
    current_scan_path: "/srv/app", cpu_usage: 1.5, mem_usage: 25.4, status: "Idle", total_files_scanned: 1234567,
    agent_version: "1.0.0", observed_ip: "10.0.0.8", dns_name: "i18n-node-01.example.test",
    first_registered_at: "2026-12-01T00:00:00Z", last_registered_at: "2027-01-02T15:04:05Z",
    last_scan_id: "scan-i18n", last_scan_finished: "2027-01-02T15:04:05Z", last_scan_severity: 5, open_findings: 1,
  };

  const findings = [{
    finding_id: "f-i18n-1", host_uuid: "agent-i18n", severity: 5,
    title: "RSA-2048 signature is quantum-vulnerable", description: "Legacy RSA signature.",
    algorithm: "RSA-2048", asset_ref: "nginx.conf:12", status: "open", policy_rule_id: "JANUS-PQC-001",
    confidence: 0.94, created_at: "2027-01-02T15:04:05Z", updated_at: "2027-01-02T15:04:05Z",
  }];

  test("overview metrics, dates, severity badges and coverage labels follow the selected locale", async ({ page }) => {
    await page.route("**/api/**", route => {
      const url = new URL(route.request().url());
      const path = url.pathname;
      if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
      if (path === "/api/overview") {
        return route.fulfill({
          status: 200,
          json: {
            assets: 1234567, components: 23456, findings: 1, critical_findings: 1234, high_findings: 0,
            open_migrations: 0, readiness_score: 62, stalled_agents: 2, algorithm_histogram: { "RSA-2048": 1 },
          },
        });
      }
      if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [asset] });
      if (path === "/api/components") {
        return route.fulfill({
          status: 200, headers: { "X-Total-Count": "1" },
          json: [{ component_id: "c-i18n", host_uuid: "agent-i18n", bom_ref: "pkg:generic/demo@1.0", name: "demo", version: "1.0", component_type: "library", file_path: "/srv/app/package.json", scan_finished_unix: 1798892645 }],
        });
      }
      if (path === "/api/findings") return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: findings });
      if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
      if (path === "/api/migrations") return route.fulfill({ status: 200, json: [] });
      if (path === "/api/sla/metrics") return route.fulfill({ status: 200, json: {} });
      return route.fulfill({ status: 200, json: [] });
    });

    await page.goto("/");
    await page.waitForFunction(() => document.getElementById("tab-overview") !== null);
    await expect(page.getByTestId("locale-select")).toHaveAttribute("aria-label", "Language");
    await expect(page.getByText("Tracked Assets", { exact: true })).toBeVisible();
    await expect(page.getByText("1,234,567", { exact: true }).first()).toBeVisible();
    await expect(page.locator('[data-severity="5"]').first()).toHaveText("Critical");
    await expect(page.getByText("1/2/2027, 3:04:05 PM").first()).toBeVisible();
    await expect(page.getByText("Scan Coverage & Evidence Freshness", { exact: true })).toBeVisible();

    const selector = page.getByTestId("locale-select");
    await selector.selectOption("fa");
    await expect(page.locator("html")).toHaveAttribute("lang", "fa");
    await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
    await expect(page.getByTestId("locale-select")).toHaveAttribute("aria-label", "زبان");
    await expect(page.locator('[data-action="toggle-high-contrast"]')).toHaveAttribute("aria-label", "کنتراست: استاندارد");
    await expect(page.getByText("گراف قرارگیری رمزنگاری و کنترل مهاجرت PQC")).toBeVisible();
    await expect(page.getByText("دارایی‌های تحت رصد", { exact: true })).toBeVisible();
    await expect(page.getByText("۱٬۲۳۴٬۵۶۷", { exact: true }).first()).toBeVisible();
    await expect(page.locator('[data-severity="5"]').first()).toHaveText("بحرانی");
    await expect(page.getByText(/۱۴۰۵\/۱۰\/۱۲/).first()).toBeVisible();
    await expect(page.getByText("پوشش اسکن و تازگی شواهد", { exact: true })).toBeVisible();
    await expect(page.getByText("تازگی شواهد", { exact: true })).toBeVisible();

    const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
    const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
    expect(seriousFa.map(v => v.id)).toEqual([]);

    await selector.selectOption("es");
    await expect(page.getByTestId("locale-select")).toHaveAttribute("aria-label", "Idioma");
    await expect(page.getByText("Activos rastreados", { exact: true })).toBeVisible();
    await expect(page.getByText("1.234.567", { exact: true }).first()).toBeVisible();
    await expect(page.locator('[data-severity="5"]').first()).toHaveText("Crítico");
    await expect(page.getByText("2/1/2027, 15:04:05").first()).toBeVisible();

    await selector.selectOption("zh");
    await expect(page.getByTestId("locale-select")).toHaveAttribute("aria-label", "语言");
    await expect(page.getByText("纳管资产", { exact: true })).toBeVisible();
    await expect(page.getByText("1,234,567", { exact: true }).first()).toBeVisible();
    await expect(page.locator('[data-severity="5"]').first()).toHaveText("严重");
    await expect(page.getByText("2027/1/2 15:04:05").first()).toBeVisible();
    await expect(page.getByText("扫描覆盖与证据新鲜度", { exact: true })).toBeVisible();
  });
});
