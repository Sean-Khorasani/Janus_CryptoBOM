import { expect, test } from "@playwright/test";

test("Fleet Host Infrastructure table virtualizes 10k assets and scrolls to the end", async ({ page }) => {
  const assets = Array.from({ length: 10000 }, (_, index) => {
    const suffix = String(index + 1).padStart(5, "0");
    return {
      host_uuid: `host-${suffix}`,
      hostname: `host-${suffix}`,
      os_name: "Linux",
      os_version: "6.8",
      arch: "x86_64",
      execution_mode: 1,
      last_seen: "2027-01-01T00:00:00Z",
      scan_progress: 100,
      current_scan_path: "/",
      cpu_usage: 1.2,
      mem_usage: 18.4,
      status: "Idle",
      total_files_scanned: 120,
      files_skipped: 0,
      agent_version: "1.4.0",
      observed_ip: `10.0.${Math.floor(index / 250)}.${index % 250}`,
      dns_name: `host-${suffix}.example.test`,
      first_registered_at: "2027-01-01T00:00:00Z",
      last_registered_at: "2027-01-01T00:00:00Z",
      last_scan_id: `scan-${suffix}`,
      last_scan_finished: "2027-01-01T00:00:00Z",
      last_scan_severity: 2,
      open_findings: 0,
    };
  });

  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({
        status: 200,
        json: { assets: 10000, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} },
      });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") {
      const limit = Number(url.searchParams.get("limit") || "50");
      const offset = Number(url.searchParams.get("offset") || "0");
      const rows = limit >= 500 ? assets : assets.slice(offset, offset + limit);
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(assets.length) }, json: rows });
    }
    if (path === "/api/retention") {
      return route.fulfill({ status: 200, json: { retention_days: 90, auto_purge: true } });
    }
    if (path === "/api/fleet/config") {
      return route.fulfill({ status: 200, json: { exclude_dirs: ".git", min_key_size: 2048, scan_schedule: "daily" } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.evaluate(() => document.getElementById("tab-fleet")?.click());

  await expect(page.getByRole("heading", { name: "Host Infrastructure Inventory" })).toBeVisible();
  const table = page.getByTestId("host-inventory-table");
  await expect(table).toBeVisible();
  await expect(page.getByTestId("host-row-host-00001")).toBeVisible();
  await expect(page.getByTestId("host-inventory-range")).toContainText("of 10000");

  const initialRendered = await table.locator('[data-testid^="host-row-"]').count();
  expect(initialRendered).toBeGreaterThan(0);
  expect(initialRendered).toBeLessThan(100);

  const scroll = page.getByTestId("host-inventory-scroll");
  await scroll.evaluate(element => { element.scrollTop = element.scrollHeight; });
  await expect(page.getByTestId("host-row-host-10000")).toBeVisible();
  await expect(page.getByTestId("host-row-host-00001")).toHaveCount(0);
  await expect(page.getByTestId("host-inventory-range")).toContainText("of 10000");

  const bottomRendered = await table.locator('[data-testid^="host-row-"]').count();
  expect(bottomRendered).toBeGreaterThan(0);
  expect(bottomRendered).toBeLessThan(100);
});
