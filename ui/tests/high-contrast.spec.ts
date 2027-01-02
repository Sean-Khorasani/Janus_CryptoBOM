import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const asset = {
  host_uuid: "hc-agent", hostname: "hc-linux-01", os_name: "Linux", os_version: "24.04",
  arch: "x86_64", execution_mode: 1, last_seen: "2027-01-02T15:04:05Z", scan_progress: 100,
  current_scan_path: "/srv/app", cpu_usage: 2, mem_usage: 25, status: "Idle", total_files_scanned: 120,
  agent_version: "1.0.0", observed_ip: "10.0.0.9", dns_name: "hc-linux-01.example.test",
  first_registered_at: "2026-12-01T00:00:00Z", last_registered_at: "2027-01-02T15:04:05Z",
  last_scan_id: "scan-hc", last_scan_finished: "2027-01-02T15:04:05Z", last_scan_severity: 5, open_findings: 1,
};

const findings = [
  {
    finding_id: "hc-finding-1", host_uuid: "hc-agent", severity: 5,
    title: "RSA-2048 signature is quantum-vulnerable", description: "Legacy RSA signature.",
    algorithm: "RSA-2048", asset_ref: "nginx.conf:12", status: "open", policy_rule_id: "JANUS-PQC-001",
    confidence: 0.94, created_at: "2027-01-02T15:04:05Z", updated_at: "2027-01-02T15:04:05Z",
  },
  {
    finding_id: "hc-finding-2", host_uuid: "hc-agent", severity: 4,
    title: "TLS 1.2 allowed on public listener", description: "TLS 1.3 required.",
    algorithm: "TLS1.2", asset_ref: "nginx.conf:20", status: "open", policy_rule_id: "JANUS-TLS-001",
    confidence: 0.88, created_at: "2027-01-02T15:04:05Z", updated_at: "2027-01-02T15:04:05Z",
  },
];

async function mockApi(page: Page) {
  await page.route("**/api/**", route => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({
        status: 200,
        json: {
          assets: 1, components: 2, findings: 2, critical_findings: 1, high_findings: 1,
          open_migrations: 0, readiness_score: 62, stalled_agents: 0, algorithm_histogram: { "RSA-2048": 1, "ML-KEM-768": 1 },
        },
      });
    }
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [asset] });
    if (path === "/api/components") {
      return route.fulfill({
        status: 200, headers: { "X-Total-Count": "1" },
        json: [{ component_id: "hc-c1", host_uuid: "hc-agent", bom_ref: "pkg:generic/demo@1.0", name: "demo", version: "1.0", component_type: "library", file_path: "/srv/app/package.json", scan_finished_unix: 1798892645 }],
      });
    }
    if (path === "/api/findings") return route.fulfill({ status: 200, headers: { "X-Total-Count": "2" }, json: findings });
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/migrations") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/sla/metrics") return route.fulfill({ status: 200, json: {} });
    return route.fulfill({ status: 200, json: [] });
  });
}

async function seriousViolations(page: Page) {
  const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  return axe.violations
    .filter(v => v.impact === "serious" || v.impact === "critical")
    .flatMap(v => v.nodes.map(n => `${v.id} [${n.target.join(" ")}]`));
}

test("high contrast toggle applies strong colors, persists, and survives dark mode", async ({ page }) => {
  await mockApi(page);
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-overview") !== null);
  await expect(page.getByRole("heading", { name: "Agent Status" })).toBeVisible();

  const toggle = page.locator('[data-action="toggle-high-contrast"]');
  await expect(page.locator("html")).toHaveAttribute("data-contrast", "standard");
  await expect(toggle).toHaveAttribute("aria-pressed", "false");
  await expect(toggle).toHaveAttribute("aria-label", "Contrast: Standard");

  const criticalBadge = page.locator('[data-severity="5"]').first();
  await expect(criticalBadge).toHaveClass(/severity-badge/);
  await expect(criticalBadge.locator("svg")).toHaveCount(1);
  await expect(criticalBadge.locator("svg")).toHaveAttribute("aria-hidden", "true");
  await expect(criticalBadge).toHaveText("Critical");

  const before = await page.evaluate(() => ({
    bg: getComputedStyle(document.documentElement).backgroundColor,
    text: getComputedStyle(document.documentElement).getPropertyValue("--color-text-primary").trim(),
  }));

  await toggle.click();
  await expect(page.locator("html")).toHaveAttribute("data-contrast", "high");
  await expect(toggle).toHaveAttribute("aria-pressed", "true");
  await expect(toggle).toHaveAttribute("aria-label", "Contrast: High");
  expect(await page.evaluate(() => localStorage.getItem("janus_contrast"))).toBe("high");

  const highLight = await page.evaluate(() => {
    const root = getComputedStyle(document.documentElement);
    const badge = getComputedStyle(document.querySelector('[data-severity="5"]')!);
    return {
      bg: root.backgroundColor,
      text: root.getPropertyValue("--color-text-primary").trim(),
      border: root.getPropertyValue("--color-border").trim(),
      badgeBg: badge.backgroundColor,
      badgeColor: badge.color,
      badgeBorderWidth: badge.borderTopWidth,
    };
  });
  expect(before.text).not.toBe("#000000");
  expect(highLight.bg).toBe("rgb(255, 255, 255)");
  expect(highLight.text).toBe("#000000");
  expect(highLight.border).toBe("#000000");
  expect(highLight.badgeBg).toBe("rgb(255, 255, 255)");
  expect(highLight.badgeColor).toBe("rgb(0, 0, 0)");
  expect(highLight.badgeBorderWidth).toBe("2px");
  expect(await seriousViolations(page)).toEqual([]);

  // Dark mode + high contrast yields black surfaces with white text/borders.
  await page.locator('[data-action="toggle-dark-mode"]').click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  const highDark = await page.evaluate(() => {
    const root = getComputedStyle(document.documentElement);
    const badge = getComputedStyle(document.querySelector('[data-severity="5"]')!);
    return {
      bg: root.backgroundColor,
      text: root.getPropertyValue("--color-text-primary").trim(),
      border: root.getPropertyValue("--color-border").trim(),
      badgeBg: badge.backgroundColor,
      badgeColor: badge.color,
    };
  });
  expect(highDark.bg).toBe("rgb(0, 0, 0)");
  expect(highDark.text).toBe("#ffffff");
  expect(highDark.border).toBe("#ffffff");
  expect(highDark.badgeBg).toBe("rgb(0, 0, 0)");
  expect(highDark.badgeColor).toBe("rgb(255, 255, 255)");
  // Let components with color transitions settle (for example the exposure graph).
  await page.waitForTimeout(300);
  expect(await seriousViolations(page)).toEqual([]);

  await page.reload();
  await page.waitForFunction(() => document.getElementById("tab-overview") !== null);
  await expect(page.locator("html")).toHaveAttribute("data-contrast", "high");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.locator('[data-action="toggle-high-contrast"]')).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator('[data-action="toggle-high-contrast"]')).toHaveAttribute("aria-label", "Contrast: High");
});

test("prefers-contrast: more enables high contrast until the user saves a preference", async ({ page }) => {
  await page.emulateMedia({ contrast: "more" });
  await mockApi(page);
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-overview") !== null);

  const toggle = page.locator('[data-action="toggle-high-contrast"]');
  await expect(page.locator("html")).toHaveAttribute("data-contrast", "high");
  await expect(toggle).toHaveAttribute("aria-pressed", "true");
  expect(await page.evaluate(() => localStorage.getItem("janus_contrast"))).toBeNull();
  expect(await seriousViolations(page)).toEqual([]);

  // Explicit opt-out is persisted and wins over the system preference after reload.
  await toggle.click();
  await expect(page.locator("html")).toHaveAttribute("data-contrast", "standard");
  await expect(toggle).toHaveAttribute("aria-pressed", "false");
  expect(await page.evaluate(() => localStorage.getItem("janus_contrast"))).toBe("standard");
  await page.reload();
  await page.waitForFunction(() => document.getElementById("tab-overview") !== null);
  await expect(page.locator("html")).toHaveAttribute("data-contrast", "standard");
  await expect(page.locator('[data-action="toggle-high-contrast"]')).toHaveAttribute("aria-pressed", "false");
});
