import { expect, test } from "@playwright/test";

test("Posture trend chart overlays mitigation windows as shaded bands and legend", async ({ page }) => {
  const base = Date.UTC(2027, 0, 10, 0, 0, 0);
  const points = [0, 1, 2, 3, 4].map(i => ({
    snapshot_id: i + 1,
    captured_at: new Date(base + i * 24 * 3600 * 1000).toISOString(),
    assets: 10,
    components: 20,
    findings: 5,
    critical_findings: 1,
    high_findings: 2,
    medium_findings: 1,
    low_findings: 1,
    open_migrations: 0,
    stalled_agents: 0,
    readiness_score: 60 + i * 5,
  }));

  await page.route("**/api/**", route => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 10, components: 20, findings: 5, critical_findings: 1, high_findings: 2, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/analytics/trends") {
      return route.fulfill({
        status: 200,
        json: {
          tenant_id: "default",
          days: 30,
          points,
          deltas: null,
          mitigation_windows: [
            {
              window_id: "win-overlay-1",
              tenant_id: "default",
              label: "PKI cutover window",
              starts_at: new Date(base + 1 * 24 * 3600 * 1000).toISOString(),
              ends_at: new Date(base + 3 * 24 * 3600 * 1000).toISOString(),
              created_at: points[0].captured_at,
            },
          ],
        },
      });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-analytics") !== null);
  await page.evaluate(() => document.getElementById("tab-analytics")?.click());

  const band = page.getByTestId("mitigation-band-win-overlay-1");
  await expect(band).toBeVisible();
  // Band spans days 1..3 of a 4-day span (points 0..4): width ~ 2/4 of plotW (496 * 0.5 = 248 +/- 2).
  const widthAttr = Number(await band.getAttribute("width"));
  expect(widthAttr).toBeGreaterThan(240);
  expect(widthAttr).toBeLessThan(256);
  const legend = page.getByTestId("trend-mitigation-windows-legend");
  await expect(legend).toContainText("Mitigation windows (shaded bands): PKI cutover window");
});
