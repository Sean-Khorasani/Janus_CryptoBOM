import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

test("locale switcher translates navigation, applies RTL and persists locale", async ({ page }) => {
  await page.route("**/api/**", route => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({
        status: 200,
        json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} },
      });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/migrations") return route.fulfill({ status: 200, json: [] });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-overview") !== null);
  const html = page.locator("html");
  const selector = page.getByTestId("locale-select");
  await expect(html).toHaveAttribute("lang", "en");
  await expect(html).toHaveAttribute("dir", "ltr");
  await expect(selector).toHaveValue("en");
  await expect(page.locator("#tab-overview")).toHaveText("Overview");
  await expect(page.locator("#tab-crisis")).toHaveText("Crisis Response");

  await selector.selectOption("fa");
  await expect(html).toHaveAttribute("lang", "fa");
  await expect(html).toHaveAttribute("dir", "rtl");
  await expect(page.locator("#tab-overview")).toHaveText("نمای کلی");
  await expect(page.locator("#tab-crisis")).toHaveText("پاسخ به بحران");
  await expect(page.locator("#tab-cases")).toHaveText("پرونده‌ها");
  await expect(page.locator("#tab-admin")).toHaveText("تنظیمات و مدیریت");
  expect(await page.evaluate(() => localStorage.getItem("janus_locale"))).toBe("fa");

  // Locale and RTL direction persist across reloads; browser lang reflects locale.
  await page.reload();
  await page.waitForFunction(() => document.getElementById("tab-overview") !== null);
  await expect(page.locator("html")).toHaveAttribute("lang", "fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByTestId("locale-select")).toHaveValue("fa");
  await expect(page.locator("#tab-overview")).toHaveText("نمای کلی");

  await page.getByTestId("locale-select").selectOption("zh");
  await expect(page.locator("html")).toHaveAttribute("lang", "zh-CN");
  await expect(page.locator("html")).toHaveAttribute("dir", "ltr");
  await expect(page.locator("#tab-overview")).toHaveText("概览");
  await expect(page.locator("#tab-crisis")).toHaveText("危机响应");

  await page.getByTestId("locale-select").selectOption("es");
  await expect(page.locator("html")).toHaveAttribute("lang", "es");
  await expect(page.locator("html")).toHaveAttribute("dir", "ltr");
  await expect(page.locator("#tab-overview")).toHaveText("Resumen");
  await expect(page.locator("#tab-crisis")).toHaveText("Respuesta a crisis");

  const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const serious = axe.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(serious.map(v => v.id)).toEqual([]);
});
