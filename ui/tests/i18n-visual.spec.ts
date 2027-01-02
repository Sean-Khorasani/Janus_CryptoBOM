import { expect, test } from "@playwright/test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const asset = {
  host_uuid: "visual-agent", hostname: "visual-linux-01", os_name: "Linux", os_version: "24.04",
  arch: "x86_64", execution_mode: 1, last_seen: "2027-01-02T15:04:05Z", scan_progress: 100,
  current_scan_path: "/srv/app", cpu_usage: 2, mem_usage: 25, status: "Idle", total_files_scanned: 1234567,
  agent_version: "1.0.0", observed_ip: "10.0.0.10", dns_name: "visual-linux-01.example.test",
  first_registered_at: "2026-12-01T00:00:00Z", last_registered_at: "2027-01-02T15:04:05Z",
  last_scan_id: "scan-visual", last_scan_finished: "2027-01-02T15:04:05Z", last_scan_severity: 5, open_findings: 1,
};

const findings = [{
  finding_id: "visual-finding-1", host_uuid: "visual-agent", severity: 5,
  title: "RSA-2048 signature is quantum-vulnerable", description: "Legacy RSA signature.",
  algorithm: "RSA-2048", asset_ref: "nginx.conf:12", status: "open", policy_rule_id: "JANUS-PQC-001",
  confidence: 0.94, created_at: "2027-01-02T15:04:05Z", updated_at: "2027-01-02T15:04:05Z",
}];

test.use({ viewport: { width: 1280, height: 900 }, timezoneId: "UTC" });

test("captures localized overview screenshots for every shipped locale", async ({ page }, testInfo) => {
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
        json: [{ component_id: "visual-c1", host_uuid: "visual-agent", bom_ref: "pkg:generic/demo@1.0", name: "demo", version: "1.0", component_type: "library", file_path: "/srv/app/package.json", scan_finished_unix: 1798892645 }],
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
  await page.evaluate(() => document.fonts.ready);

  const locales = [
    { code: "en", lang: "en", dir: "ltr", label: "Tracked Assets" },
    { code: "fa", lang: "fa", dir: "rtl", label: "دارایی‌های تحت رصد" },
    { code: "zh", lang: "zh-CN", dir: "ltr", label: "纳管资产" },
    { code: "es", lang: "es", dir: "ltr", label: "Activos rastreados" },
  ] as const;
  const hashes = new Set<string>();

  for (const locale of locales) {
    await page.getByTestId("locale-select").selectOption(locale.code);
    await expect(page.locator("html")).toHaveAttribute("lang", locale.lang);
    await expect(page.locator("html")).toHaveAttribute("dir", locale.dir);
    await expect(page.getByText(locale.label, { exact: true })).toBeVisible();

    const path = testInfo.outputPath(`overview-${locale.code}.png`);
    const buffer = await page.screenshot({ path, fullPage: true, animations: "disabled" });
    expect(buffer.length).toBeGreaterThan(5_000);
    const fileBytes = readFileSync(path);
    expect(fileBytes.length).toBe(buffer.length);
    // PNG IHDR width/height: full-page screenshots keep viewport width and at least viewport height.
    expect(fileBytes.readUInt32BE(16)).toBe(1280);
    expect(fileBytes.readUInt32BE(20)).toBeGreaterThanOrEqual(900);
    hashes.add(createHash("sha256").update(buffer).digest("hex"));
    await testInfo.attach(`locale-overview-${locale.code}.png`, { path, contentType: "image/png" });
  }

  // Each locale renders visibly distinct localized text/date/number formatting.
  expect(hashes.size).toBe(locales.length);
});
